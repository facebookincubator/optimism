// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <variant>
#include <vector>

#include "quilt_attribution/core.hpp"
#include "quilt_attribution/crypto.hpp"

namespace qa = quilt_attribution;
namespace qc = quilt_attribution::crypto;

namespace {

using Bytes = std::vector<std::uint8_t>;
using Purpose = qc::AnyCryptoPurpose;
using Tracked = qa::Tracked<Bytes, Purpose>;
using Enforced = qa::Enforced<Bytes, Purpose>;
using Slot = std::variant<Tracked, Enforced>;

class Recorder final : public qa::Sink<Purpose> {
 public:
  explicit Recorder(std::vector<std::string>* log) : log_(log) {}

  std::uint64_t bind(const qa::Origin& origin) const override {
    ++next_;
    log_->push_back("bind " + origin.name() + " " + std::to_string(next_));
    return next_;
  }

  void record(const qa::Event<Purpose>& event) const override {
    std::string line = "event " + std::to_string(event.handle) + " " + event.origin.name() + " ";
    switch (event.kind) {
      case qa::ActionKind::kUse:
        line += "use " + std::string(qc::label(*event.purpose));
        break;
      case qa::ActionKind::kCopy:
        line += "copy";
        break;
      case qa::ActionKind::kDerive:
        line += "derive";
        break;
      case qa::ActionKind::kDeclassify:
        line += "declassify " + std::string(event.reason);
        break;
    }
    log_->push_back(line);
  }

 private:
  std::vector<std::string>* log_;
  mutable std::uint64_t next_ = 0;
};

Bytes from_hex(const std::string& hex) {
  Bytes out;
  for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
    out.push_back(static_cast<std::uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16)));
  }
  return out;
}

std::string to_hex(const Bytes& bytes) {
  static const char* digits = "0123456789abcdef";
  std::string out;
  for (std::uint8_t b : bytes) {
    out += digits[b >> 4];
    out += digits[b & 0x0f];
  }
  return out;
}

Purpose purpose_of(const std::string& label) {
  std::optional<Purpose> p = qc::purpose_from_label(label);
  if (!p) {
    throw std::runtime_error("unknown purpose label " + label);
  }
  return *p;
}

struct Scenario {
  std::string name;
  std::vector<std::string> commands;
  std::vector<std::string> expected;
};

std::vector<Scenario> parse(const std::filesystem::path& file) {
  std::ifstream in(file);
  std::vector<Scenario> out;
  std::string line;
  bool open = false;
  bool in_expect = false;
  while (std::getline(in, line)) {
    if (line.empty()) {
      continue;
    }
    if (line.rfind("scenario ", 0) == 0) {
      out.push_back(Scenario{line.substr(9), {}, {}});
      open = true;
      in_expect = false;
    } else if (line == "expect") {
      in_expect = true;
    } else if (line == "end") {
      open = false;
      in_expect = false;
    } else {
      if (!open) {
        throw std::runtime_error("line outside scenario: " + line);
      }
      if (in_expect) {
        out.back().expected.push_back(line);
      } else {
        out.back().commands.push_back(line);
      }
    }
  }
  return out;
}

std::vector<std::string> run(const Scenario& scenario) {
  std::vector<std::string> log;
  Recorder recorder(&log);
  qa::NullSink<Purpose> null_sink;
  const qa::Sink<Purpose>* sink = nullptr;
  std::map<std::string, Slot> vars;

  for (const std::string& cmd : scenario.commands) {
    std::istringstream stream(cmd);
    std::vector<std::string> t;
    std::string word;
    while (stream >> word) {
      t.push_back(word);
    }
    const std::string& op = t.at(0);

    if (op == "sink") {
      sink = t.at(1) == "recording" ? static_cast<const qa::Sink<Purpose>*>(&recorder)
                                    : static_cast<const qa::Sink<Purpose>*>(&null_sink);
    } else if (op == "tracked") {
      vars.emplace(t.at(1), Tracked(from_hex(t.at(3)), qa::Origin(t.at(2)), sink));
    } else if (op == "enforced") {
      vars.emplace(t.at(1), Enforced(from_hex(t.at(3)), qa::Origin(t.at(2)), sink));
    } else if (op == "use") {
      const Purpose p = purpose_of(t.at(2));
      Slot& slot = vars.at(t.at(1));
      if (auto* tracked = std::get_if<Tracked>(&slot)) {
        tracked->use_for(p);
      } else {
        std::get<Enforced>(slot).with(p, [](const Bytes&) {});
      }
    } else if (op == "raw") {
      Slot& slot = vars.at(t.at(1));
      auto* tracked = std::get_if<Tracked>(&slot);
      if (tracked == nullptr) {
        throw std::runtime_error("raw is not available on enforced values");
      }
      tracked->raw();
    } else if (op == "derive" && t.size() == 3) {
      Slot& slot = vars.at(t.at(1));
      auto* tracked = std::get_if<Tracked>(&slot);
      if (tracked == nullptr) {
        throw std::runtime_error("enforced derive needs a purpose label");
      }
      vars.emplace(t.at(2), tracked->derive(tracked->raw()));
    } else if (op == "derive" && t.size() == 4) {
      const Purpose p = purpose_of(t.at(3));
      Slot& slot = vars.at(t.at(1));
      auto* enforced = std::get_if<Enforced>(&slot);
      if (enforced == nullptr) {
        throw std::runtime_error("tracked derive takes no purpose label");
      }
      vars.emplace(t.at(2), enforced->derive(p, [](const Bytes& v) { return v; }));
    } else if (op == "clone") {
      Slot& slot = vars.at(t.at(1));
      if (auto* tracked = std::get_if<Tracked>(&slot)) {
        Tracked copy(*tracked);
        vars.emplace(t.at(2), std::move(copy));
      } else {
        Enforced copy(std::get<Enforced>(slot));
        vars.emplace(t.at(2), std::move(copy));
      }
    } else if (op == "declassify") {
      Slot slot = std::move(vars.at(t.at(1)));
      vars.erase(t.at(1));
      Bytes value;
      if (auto* tracked = std::get_if<Tracked>(&slot)) {
        value = std::move(*tracked).declassify(t.at(2));
      } else {
        value = std::move(std::get<Enforced>(slot)).declassify(t.at(2));
      }
      log.push_back("value " + to_hex(value));
    } else {
      throw std::runtime_error("unknown command: " + cmd);
    }
  }
  return log;
}

}  // namespace

int main() {
  std::vector<std::filesystem::path> files;
  for (const auto& entry : std::filesystem::directory_iterator(QUILT_INTEROP_SCENARIOS)) {
    if (entry.path().extension() == ".scn") {
      files.push_back(entry.path());
    }
  }
  std::sort(files.begin(), files.end());

  int total = 0;
  int failures = 0;
  for (const auto& file : files) {
    for (const Scenario& scenario : parse(file)) {
      ++total;
      std::vector<std::string> actual;
      try {
        actual = run(scenario);
      } catch (const std::exception& e) {
        actual = {std::string("exception: ") + e.what()};
      }
      if (actual != scenario.expected) {
        ++failures;
        std::cerr << file.string() << " :: " << scenario.name << "\n--- expected\n";
        for (const auto& line : scenario.expected) {
          std::cerr << line << "\n";
        }
        std::cerr << "--- actual\n";
        for (const auto& line : actual) {
          std::cerr << line << "\n";
        }
      }
    }
  }
  if (total == 0) {
    std::cerr << "no scenarios found in " << QUILT_INTEROP_SCENARIOS << "\n";
    return 1;
  }
  std::cout << (total - failures) << "/" << total << " interop scenarios match\n";
  return failures == 0 ? 0 : 1;
}

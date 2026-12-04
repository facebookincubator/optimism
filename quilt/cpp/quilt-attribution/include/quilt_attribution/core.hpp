// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

#ifndef QUILT_ATTRIBUTION_CORE_HPP_
#define QUILT_ATTRIBUTION_CORE_HPP_

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

namespace quilt_attribution {

class Origin {
 public:
  explicit Origin(std::string name) : name_(std::move(name)) {}

  const std::string& name() const { return name_; }

 private:
  std::string name_;
};

enum class ActionKind { kUse, kCopy, kDerive, kDeclassify };

template <typename P>
struct Event {
  const Origin& origin;
  std::uint64_t handle;
  ActionKind kind;
  std::optional<P> purpose;
  std::string_view reason;
};

template <typename P>
class Sink {
 public:
  Sink() = default;
  Sink(const Sink&) = delete;
  Sink& operator=(const Sink&) = delete;
  virtual ~Sink() = default;

  virtual std::uint64_t bind(const Origin& origin) const {
    (void)origin;
    return 0;
  }

  virtual void record(const Event<P>& event) const = 0;
};

template <typename P>
class NullSink final : public Sink<P> {
 public:
  void record(const Event<P>& event) const override { (void)event; }
};

template <typename T, typename P>
class Tracked {
 public:
  Tracked(T value, Origin origin, const Sink<P>* sink)
      : value_(std::move(value)),
        origin_(std::move(origin)),
        sink_(sink),
        handle_(sink->bind(origin_)) {}

  Tracked(Tracked&&) = default;
  Tracked& operator=(Tracked&&) = delete;

  Tracked(const Tracked& other)
      : value_(other.value_),
        origin_(other.origin_),
        sink_(other.sink_),
        handle_(other.handle_) {
    other.emit(ActionKind::kCopy, std::nullopt, {});
  }
  Tracked& operator=(const Tracked&) = delete;

  ~Tracked() = default;

  const Origin& origin() const { return origin_; }

  const T& use_for(P purpose) const {
    emit(ActionKind::kUse, purpose, {});
    return value_;
  }

  const T& raw() const { return value_; }

  template <typename U>
  Tracked<U, P> derive(U value) const {
    emit(ActionKind::kDerive, std::nullopt, {});
    return Tracked<U, P>(std::move(value), origin_, sink_, handle_);
  }

  T declassify(std::string_view reason) && {
    emit(ActionKind::kDeclassify, std::nullopt, reason);
    return std::move(value_);
  }

 private:
  template <typename, typename>
  friend class Tracked;

  Tracked(T value, const Origin& origin, const Sink<P>* sink, std::uint64_t handle)
      : value_(std::move(value)), origin_(origin), sink_(sink), handle_(handle) {}

  void emit(ActionKind kind, std::optional<P> purpose, std::string_view reason) const {
    sink_->record(Event<P>{origin_, handle_, kind, purpose, reason});
  }

  T value_;
  Origin origin_;
  const Sink<P>* sink_;
  std::uint64_t handle_;
};

template <typename T, typename P>
class Enforced {
 public:
  Enforced(T value, Origin origin, const Sink<P>* sink)
      : value_(std::move(value)),
        origin_(std::move(origin)),
        sink_(sink),
        handle_(sink->bind(origin_)) {}

  Enforced(Enforced&&) = default;
  Enforced& operator=(Enforced&&) = delete;

  Enforced(const Enforced& other)
      : value_(other.value_),
        origin_(other.origin_),
        sink_(other.sink_),
        handle_(other.handle_) {
    other.emit(ActionKind::kCopy, std::nullopt, {});
  }
  Enforced& operator=(const Enforced&) = delete;

  ~Enforced() = default;

  const Origin& origin() const { return origin_; }

  template <typename F>
  decltype(auto) with(P purpose, F&& f) const {
    emit(ActionKind::kUse, purpose, {});
    return std::forward<F>(f)(value_);
  }

  template <typename F>
  auto derive(P purpose, F&& f) const {
    using U = std::decay_t<decltype(std::forward<F>(f)(std::declval<const T&>()))>;
    emit(ActionKind::kUse, purpose, {});
    return Enforced<U, P>(std::forward<F>(f)(value_), origin_, sink_, handle_);
  }

  T declassify(std::string_view reason) && {
    emit(ActionKind::kDeclassify, std::nullopt, reason);
    return std::move(value_);
  }

 private:
  template <typename, typename>
  friend class Enforced;

  Enforced(T value, const Origin& origin, const Sink<P>* sink, std::uint64_t handle)
      : value_(std::move(value)), origin_(origin), sink_(sink), handle_(handle) {}

  void emit(ActionKind kind, std::optional<P> purpose, std::string_view reason) const {
    sink_->record(Event<P>{origin_, handle_, kind, purpose, reason});
  }

  T value_;
  Origin origin_;
  const Sink<P>* sink_;
  std::uint64_t handle_;
};

}  // namespace quilt_attribution

#endif  // QUILT_ATTRIBUTION_CORE_HPP_

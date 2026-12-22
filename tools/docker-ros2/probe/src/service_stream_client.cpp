// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

// One add_two_ints request every 200 ms for 15 s, arguments (i, 1000*i+7). It
// does not wait for a server: the server may start late, and the requests sent
// before it exists are simply not answered.

#include <chrono>
#include <cstdio>
#include <future>
#include <memory>
#include <vector>

#include <example_interfaces/srv/add_two_ints.hpp>
#include <rclcpp/executors/single_threaded_executor.hpp>
#include <rclcpp/rclcpp.hpp>

using AddTwoInts = example_interfaces::srv::AddTwoInts;

namespace {

constexpr int kCalls = 75;

template<typename T>
std::shared_future<T> as_shared(std::future<T> f) {return f.share();}
template<typename T>
std::shared_future<T> as_shared(std::shared_future<T> f) {return f;}

struct Pending
{
  int index;
  long long a;
  long long b;
  std::shared_future<std::shared_ptr<AddTwoInts::Response>> future;
  bool reported;
};

}  // namespace

int main(int argc, char ** argv)
{
  rclcpp::init(argc, argv);
  auto node = std::make_shared<rclcpp::Node>("service_stream_client");
  auto client = node->create_client<AddTwoInts>("/framing_add_two");
  rclcpp::executors::SingleThreadedExecutor executor;
  executor.add_node(node);

  std::vector<Pending> pending;
  pending.reserve(kCalls);
  int answered = 0;
  int wrong = 0;
  auto report = [&pending, &answered, &wrong]() {
    for (auto & p : pending) {
      if (p.reported || p.future.wait_for(std::chrono::seconds(0)) != std::future_status::ready) {
        continue;
      }
      p.reported = true;
      const long long got = p.future.get()->sum;
      const long long expect = p.a + p.b;
      const bool match = got == expect;
      match ? ++answered : ++wrong;
      std::printf("CALL_RESULT i=%d a=%lld b=%lld got=%lld expect=%lld verdict=%s\n", p.index,
        p.a, p.b, got, expect, match ? "OK" : "WRONG_ANSWER");
    }
    std::fflush(stdout);
  };

  for (int i = 1; i <= kCalls; ++i) {
    const long long a = i;
    const long long b = static_cast<long long>(i) * 1000 + 7;
    auto request = std::make_shared<AddTwoInts::Request>();
    request->a = a;
    request->b = b;
    auto sent = client->async_send_request(request);
    pending.push_back(Pending{i, a, b, as_shared(std::move(sent.future)), false});
    std::printf("SENT i=%d a=%lld b=%lld\n", i, a, b);
    std::fflush(stdout);
    const auto next = std::chrono::steady_clock::now() + std::chrono::milliseconds(200);
    while (std::chrono::steady_clock::now() < next) {
      executor.spin_some(std::chrono::milliseconds(5));
      report();
    }
  }

  const auto drain_until = std::chrono::steady_clock::now() + std::chrono::seconds(10);
  while (std::chrono::steady_clock::now() < drain_until) {
    executor.spin_some(std::chrono::milliseconds(5));
    report();
  }
  std::printf("STREAM_DONE sent=%d answered=%d wrong=%d unanswered=%d\n", kCalls, answered,
    wrong, kCalls - answered - wrong);
  std::fflush(stdout);
  rclcpp::shutdown();
  return 0;
}

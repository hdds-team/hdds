// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

// Two service clients in ONE process calling /framing_add_two with different
// arguments. Calls are interleaved (client A then client B for each round, or
// the reverse), so both clients have a request pending on the same sequence
// numbers when the answers come back. Each answer is checked against the sum
// of its own arguments; an answer that equals the other client's sum is
// reported as WRONG_ANSWER_FOREIGN_SUM.
//
// usage: two_clients_probe a_first|b_first

#include <chrono>
#include <cstdio>
#include <future>
#include <memory>
#include <string>
#include <vector>

#include <example_interfaces/srv/add_two_ints.hpp>
#include <rclcpp/rclcpp.hpp>

using AddTwoInts = example_interfaces::srv::AddTwoInts;

namespace {

constexpr int kRounds = 4;
// Client A sends (kArgAx, kArgAy); client B sends (kArgBx, kArgBy).
constexpr long long kArgAx = 7;
constexpr long long kArgAy = -3;
constexpr long long kArgBx = 100;
constexpr long long kArgBy = 23;

// Some rclcpp releases hand back a std::future, others a std::shared_future.
template<typename T>
std::shared_future<T> as_shared(std::future<T> f) {return f.share();}
template<typename T>
std::shared_future<T> as_shared(std::shared_future<T> f) {return f;}

struct Call
{
  char client;
  int round;
  long long a;
  long long b;
  long long expect;
  long long foreign;
  std::shared_future<std::shared_ptr<AddTwoInts::Response>> future;
  bool done;
};

}  // namespace

int main(int argc, char ** argv)
{
  const bool a_first = argc > 1 && std::string(argv[1]) == "a_first";
  rclcpp::init(argc, argv);
  auto node = std::make_shared<rclcpp::Node>("two_clients_probe");
  auto client_a = node->create_client<AddTwoInts>("/framing_add_two");
  auto client_b = node->create_client<AddTwoInts>("/framing_add_two");
  rclcpp::executors::SingleThreadedExecutor executor;
  executor.add_node(node);

  const bool up = client_a->wait_for_service(std::chrono::seconds(15)) &&
    client_b->wait_for_service(std::chrono::seconds(15));
  std::printf("CLIENTS_UP order=%s service=%s\n", a_first ? "a_first" : "b_first",
    up ? "yes" : "no");
  std::fflush(stdout);

  std::vector<Call> calls;
  for (int round = 1; round <= kRounds; ++round) {
    for (int step = 0; step < 2; ++step) {
      const bool is_a = (step == 0) == a_first;
      Call call{is_a ? 'A' : 'B', round, is_a ? kArgAx : kArgBx, is_a ? kArgAy : kArgBy, 0, 0,
        {}, false};
      call.expect = call.a + call.b;
      call.foreign = is_a ? kArgBx + kArgBy : kArgAx + kArgAy;
      auto request = std::make_shared<AddTwoInts::Request>();
      request->a = call.a;
      request->b = call.b;
      auto & client = is_a ? client_a : client_b;
      auto sent = client->async_send_request(request);
      call.future = as_shared(std::move(sent.future));
      std::printf("SENT client=%c round=%d args=%lld,%lld request=%lld\n", call.client,
        round, call.a, call.b, static_cast<long long>(sent.request_id));
      std::fflush(stdout);
      calls.push_back(std::move(call));
    }
  }

  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
  int ok = 0, foreign = 0, wrong = 0, timeout = 0;
  for (auto & call : calls) {
    while (std::chrono::steady_clock::now() < deadline &&
      call.future.wait_for(std::chrono::seconds(0)) != std::future_status::ready)
    {
      executor.spin_some(std::chrono::milliseconds(5));
    }
    if (call.future.wait_for(std::chrono::seconds(0)) != std::future_status::ready) {
      ++timeout;
      std::printf("CLIENT_RESULT client=%c round=%d args=%lld,%lld verdict=TIMEOUT\n",
        call.client, call.round, call.a, call.b);
      std::fflush(stdout);
      continue;
    }
    const long long got = call.future.get()->sum;
    const char * verdict = "OK";
    if (got == call.expect) {
      ++ok;
    } else if (got == call.foreign) {
      verdict = "WRONG_ANSWER_FOREIGN_SUM";
      ++foreign;
    } else {
      verdict = "WRONG_ANSWER";
      ++wrong;
    }
    std::printf("CLIENT_RESULT client=%c round=%d args=%lld,%lld got=%lld expect=%lld verdict=%s\n",
      call.client, call.round, call.a, call.b, got, call.expect, verdict);
    std::fflush(stdout);
  }
  std::printf("TWO_CLIENTS_DONE order=%s ok=%d foreign=%d wrong=%d timeout=%d\n",
    a_first ? "a_first" : "b_first", ok, foreign, wrong, timeout);
  std::fflush(stdout);
  rclcpp::shutdown();
  return 0;
}

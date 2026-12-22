// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

/**
 * @file test_keyed_reader.cpp
 * @brief HDDS C++ SDK: create_reader<T>() of a keyed type gives a keyed reader
 *
 * A type with hdds_has_key() goes through the keyed C reader
 * (hdds_reader_create_keyed / hdds_subscriber_create_reader_keyed), so three
 * instances written on one keyed writer are each kept with KEEP_LAST 1 (DDS
 * 1.4 2.2.3.18). A plain reader would keep one sample for the whole topic and
 * deliver only the last instance written. The four readers below exercise both
 * overloads of create_reader<T>() on Participant and on Subscriber.
 *
 * Build (from the repository root, after `cargo build -p hdds-c`):
 *   g++ -std=c++17 -Wall -Wextra -o test_keyed_reader_cpp sdk/cxx/tests/test_keyed_reader.cpp \
 *       sdk/cxx/src/{participant,writer,reader,qos,waitset,logging,telemetry,pubsub}.cpp \
 *       -Isdk/cxx/include -Isdk/c/include \
 *       -Ltarget/debug -lhdds_c -lpthread -ldl -lm
 *   LD_LIBRARY_PATH=target/debug ./test_keyed_reader_cpp
 */

#include <hdds.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <thread>

namespace {

/// A keyed type: the key is the instance id (one byte, CDR2 LE).
struct Keyed {
    static constexpr std::uint32_t hdds_extensibility = 0;
    static constexpr const char* hdds_type_name = "pin::KeyedSample";
    static bool hdds_has_key() { return true; }

    std::uint8_t id = 0;
    std::uint8_t round = 0;

    bool hdds_compute_key(std::uint8_t* out, bool /*protected_hash*/) const noexcept {
        std::memset(out, 0, 16);
        out[0] = id;
        return true;
    }
    int encode_key_cdr2_le(std::uint8_t* dst, std::size_t len) const noexcept {
        if (len < 1) return -1;
        dst[0] = id;
        return 1;
    }
    int encode_cdr2_le(std::uint8_t* dst, std::size_t len) const noexcept {
        if (len < 2) return -1;
        dst[0] = id;
        dst[1] = round;
        return 2;
    }
    int decode_cdr2_le(const std::uint8_t* src, std::size_t len) noexcept {
        if (len < 2) return -1;
        id = src[0];
        round = src[1];
        return 2;
    }
};

int checks_run = 0;
int checks_failed = 0;

void expect(bool ok, const std::string& what) {
    ++checks_run;
    if (!ok) {
        ++checks_failed;
        std::printf("FAIL: %s\n", what.c_str());
    }
}

/// Writes ROUNDS rounds of the three instances, takes after each round, and
/// returns the samples taken per instance.
template<typename Reader>
std::array<int, 3> write_and_take(hdds::TypedDataWriter<Keyed>& writer, Reader& reader, int rounds) {
    std::array<int, 3> counts{0, 0, 0};
    auto drain = [&]() {
        while (auto sample = reader.take()) {
            if (sample->id >= 1 && sample->id <= 3) counts[sample->id - 1] += 1;
        }
    };
    for (int round = 0; round < rounds; ++round) {
        for (std::uint8_t id = 1; id <= 3; ++id) {
            writer.write(Keyed{id, static_cast<std::uint8_t>(round)});
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        drain();
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    drain();
    return counts;
}

/// Every instance must be delivered in at least 80% of the rounds.
void expect_each_instance(const std::array<int, 3>& counts, int rounds, const std::string& label) {
    std::printf("%s delivered per instance [%d, %d, %d] of %d rounds\n", label.c_str(),
                counts[0], counts[1], counts[2], rounds);
    for (std::size_t i = 0; i < counts.size(); ++i) {
        expect(counts[i] * 10 >= rounds * 8,
               label + ": instance " + std::to_string(i + 1) + " delivered " +
                   std::to_string(counts[i]) + " of " + std::to_string(rounds) + " rounds");
    }
}

constexpr int kRounds = 60;

}  // namespace

int main() {
    hdds::Participant participant("cxx_keyed_reader", hdds::TransportMode::IntraProcess);

    hdds::QoS depth_one = hdds::QoS::best_effort();
    depth_one.history_depth(1);

    // Participant, overload with QoS.
    {
        auto writer = participant.create_writer<Keyed>("rt/check/cxx_keyed_participant_qos");
        auto reader = participant.create_reader<Keyed>("rt/check/cxx_keyed_participant_qos", depth_one);
        std::this_thread::sleep_for(std::chrono::milliseconds(800));
        expect_each_instance(write_and_take(writer, reader, kRounds), kRounds,
                             "participant+qos");
    }

    // Participant, overload without QoS.
    {
        auto writer = participant.create_writer<Keyed>("rt/check/cxx_keyed_participant_default");
        auto reader = participant.create_reader<Keyed>("rt/check/cxx_keyed_participant_default");
        std::this_thread::sleep_for(std::chrono::milliseconds(800));
        expect_each_instance(write_and_take(writer, reader, kRounds), kRounds,
                             "participant+default");
    }

    // Subscriber, overload with QoS.
    {
        auto subscriber = participant.create_subscriber();
        auto writer = participant.create_writer<Keyed>("rt/check/cxx_keyed_subscriber_qos");
        auto reader = subscriber->create_reader<Keyed>("rt/check/cxx_keyed_subscriber_qos", depth_one);
        std::this_thread::sleep_for(std::chrono::milliseconds(800));
        expect_each_instance(write_and_take(writer, reader, kRounds), kRounds,
                             "subscriber+qos");
    }

    // Subscriber, overload without QoS.
    {
        auto subscriber = participant.create_subscriber();
        auto writer = participant.create_writer<Keyed>("rt/check/cxx_keyed_subscriber_default");
        auto reader = subscriber->create_reader<Keyed>("rt/check/cxx_keyed_subscriber_default");
        std::this_thread::sleep_for(std::chrono::milliseconds(800));
        expect_each_instance(write_and_take(writer, reader, kRounds), kRounds,
                             "subscriber+default");
    }

    std::printf("%d checks, %d failed\n", checks_run, checks_failed);
    return checks_failed == 0 ? 0 : 1;
}

// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

// Writes service request samples that carry a valid identity but a body that
// cannot be decoded as AddTwoInts_Request (3 bytes; the request needs 16). A
// server must refuse each of them and go on serving. The library is loaded by
// path, so the probe does not link against the hdds C library.
//
// usage: undeserializable_request_writer [seconds] [interval_ms]

#define _POSIX_C_SOURCE 200809L

#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct HddsParticipant HddsParticipant;
typedef struct HddsDataWriter HddsDataWriter;
typedef struct HddsQoS HddsQoS;

typedef HddsParticipant * (*participant_create_fn)(const char *);
typedef HddsQoS * (*qos_reliable_fn)(void);
typedef HddsDataWriter * (*writer_create_fn)(
  HddsParticipant *, const char *, const char *, const HddsQoS *);
typedef int (*qos_set_representation_fn)(HddsQoS *, const int16_t *, size_t);
typedef int (*writer_write_svc_fn)(
  HddsDataWriter *, const void *, size_t, uint8_t, uint8_t, const uint8_t *, int64_t,
  const uint8_t *, int64_t *);

#define HDDS_OK 0
// DATA_REPRESENTATION XCDR (0): the representation rmw_hdds endpoints use.
#define HDDS_XCDR_REPRESENTATION 0
#define SVC_FAMILY_OOB 1
// A request is the OOB_REQUEST family, not the OOB reply family.
#define SVC_FAMILY_OOB_REQUEST 3
// HDDS_SVC_MASK_OOB: the request's expected family mask (a check, not 0 = no check).
#define SVC_MASK_OOB 1

// Copies the symbol's address into a function pointer of matching size: a
// direct object-to-function pointer cast is not ISO C.
static void resolve(void * lib, const char * name, void * function)
{
  void * symbol = dlsym(lib, name);
  if (symbol == NULL) {
    fprintf(stderr, "undeserializable_request_writer: missing symbol %s\n", name);
    exit(2);
  }
  memcpy(function, &symbol, sizeof(symbol));
}

int main(int argc, char ** argv)
{
  const int seconds = argc > 1 ? atoi(argv[1]) : 12;
  const int interval_ms = argc > 2 ? atoi(argv[2]) : 300;

  // The hdds participant reads HDDS_DOMAIN_ID; the ROS environment names
  // the domain in ROS_DOMAIN_ID.
  if (getenv("HDDS_DOMAIN_ID") == NULL && getenv("ROS_DOMAIN_ID") != NULL) {
    setenv("HDDS_DOMAIN_ID", getenv("ROS_DOMAIN_ID"), 1);
  }

  const char * path = getenv("HDDS_RMW_SO");
  if (path == NULL) {
    path = "/build/ws/install/rmw_hdds/lib/librmw_hdds.so";
  }
  void * lib = dlopen(path, RTLD_NOW | RTLD_GLOBAL);
  if (lib == NULL) {
    fprintf(stderr, "undeserializable_request_writer: %s\n", dlerror());
    return 2;
  }

  participant_create_fn participant_create = NULL;
  qos_reliable_fn qos_reliable = NULL;
  writer_create_fn writer_create = NULL;
  writer_write_svc_fn writer_write_svc = NULL;
  qos_set_representation_fn qos_set_representation = NULL;
  resolve(lib, "hdds_participant_create", &participant_create);
  resolve(lib, "hdds_qos_reliable", &qos_reliable);
  resolve(lib, "hdds_writer_create_service_with_type", &writer_create);
  resolve(lib, "hdds_writer_write_svc", &writer_write_svc);
  resolve(lib, "hdds_qos_set_data_representation", &qos_set_representation);

  HddsParticipant * participant = participant_create("undeserializable_request_writer");
  if (participant == NULL) {
    fprintf(stderr, "undeserializable_request_writer: no participant\n");
    return 3;
  }
  HddsQoS * qos = qos_reliable();
  const int16_t representation[1] = {HDDS_XCDR_REPRESENTATION};
  if (qos_set_representation(qos, representation, 1) != HDDS_OK) {
    fprintf(stderr, "undeserializable_request_writer: representation refused\n");
    return 3;
  }
  // The request topic of service /framing_add_two (rmw_hdds names).
  HddsDataWriter * writer = writer_create(
    participant, "rq/framing_add_twoRequest",
    "example_interfaces::srv::dds_::AddTwoInts_Request_", qos);
  if (writer == NULL) {
    fprintf(stderr, "undeserializable_request_writer: no writer\n");
    return 3;
  }
  printf("GARBAGE_WRITER_UP topic=rq/framing_add_twoRequest body_bytes=3\n");
  fflush(stdout);

  const uint8_t body[3] = {0xde, 0xad, 0xbe};
  const uint8_t ib16_unused[16] = {0};
  const uint8_t related_guid[16] = {0x6b, 0x17, 0x42, 0x9c, 0x01, 0x00, 0x00, 0x00,
                                    0x02, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x01};
  const int rounds = (seconds * 1000) / (interval_ms > 0 ? interval_ms : 1);
  int written = 0;
  for (int i = 0; i < rounds; ++i) {
    int64_t sn = 0;
    const int status = writer_write_svc(writer, body, sizeof(body), SVC_FAMILY_OOB_REQUEST,
        SVC_MASK_OOB, related_guid, (int64_t)(i + 1), ib16_unused, &sn);
    if (status == HDDS_OK) {
      ++written;
    }
    printf("GARBAGE_SENT i=%d status=%d\n", i + 1, status);
    fflush(stdout);
    struct timespec tick = {interval_ms / 1000, (long)(interval_ms % 1000) * 1000000L};
    nanosleep(&tick, NULL);
  }
  printf("GARBAGE_DONE sent=%d\n", written);
  fflush(stdout);
  return 0;
}

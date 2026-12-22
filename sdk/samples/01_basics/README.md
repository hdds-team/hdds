# 01_basics - Basic HDDS Samples

This directory contains basic HDDS samples demonstrating core pub/sub functionality.

## Samples

| Sample | Description |
|--------|-------------|
| `hello_world` | Simple pub/sub with a HelloWorld message type |
| `multi_participant` | Multiple participants in same process |
| `multi_topic` | Publishing/subscribing to multiple topics |
| `instance_keys` | Using keyed instances for data management |

## Running the Samples

### Prerequisites

Build HDDS first. The C and C++ samples need the C library built on its own:
```bash
cd /path/to/hdds
cargo build --release -p hdds-c    # or: make sdk-c
```

Do not use a workspace-wide `cargo build --release` for them: it unifies features
and links the ROS 2 layer into `libhdds_c`, which then fails to load with undefined
`rosidl_runtime_c__*` symbols. Building `-p hdds-c` relinks it without them.

### Python

```bash
cd python

# Terminal 1 - Subscriber
python hello_world.py

# Terminal 2 - Publisher
python hello_world.py pub
```

### C

```bash
cd c
cmake -B build
cmake --build build

# Terminal 1 - Subscriber
./build/hello_world

# Terminal 2 - Publisher
./build/hello_world pub
```

### C++

```bash
cd cpp
cmake -B build
cmake --build build

# Terminal 1 - Subscriber
./build/hello_world

# Terminal 2 - Publisher
./build/hello_world pub
```

### Java (22+ / Panama FFI)

```bash
cd java

# Terminal 1 - Subscriber
./run.sh

# Terminal 2 - Publisher
./run.sh pub
```

No JNI, no jextract, no dependencies - uses `java.lang.foreign` (standard since JDK 22)
to call the HDDS C library directly.

### Rust

The sample includes the generated `HelloWorld` type from `rust/generated/helloworld.rs`.
That directory is git-ignored, so generate it once with `hddsgen` (install it first:
see the [installation guide](../../../docs/getting-started/installation/linux.md)):

```bash
cd rust
mkdir -p generated
hddsgen gen rust ../../idl/HelloWorld.idl -o generated/helloworld.rs
```

`sdk/samples/scripts/generate.sh` generates the types of every sample at once.

Both terminals must use the same DDS domain: export the same `HDDS_DOMAIN_ID` in each
(unset means domain 0).

```bash
# Terminal 1 - Subscriber
export HDDS_DOMAIN_ID=42
cargo run --bin hello_world

# Terminal 2 - Publisher
export HDDS_DOMAIN_ID=42
cargo run --bin hello_world -- pub
```

## Expected Output

Rust `hello_world` with `HDDS_DOMAIN_ID=42`. Start the subscriber first: the
publisher waits for it to match before writing.

### Publisher
```
============================================================
HDDS Hello World Sample
The fundamental DDS publish-subscribe pattern
============================================================

Creating DDS Participant...
  Name: HelloWorld
  Domain: 42
  Transport: UdpMulticast

Creating DataWriter...
Waiting for a subscriber...
Publishing 10 messages...

  [0] Published: "Hello from HDDS Rust!" (id=0)
  [1] Published: "Hello from HDDS Rust!" (id=1)
  ...
  [9] Published: "Hello from HDDS Rust!" (id=9)

Publisher finished.

Cleanup complete.
```

### Subscriber
```
============================================================
HDDS Hello World Sample
The fundamental DDS publish-subscribe pattern
============================================================

Creating DDS Participant...
  Name: HelloWorld
  Domain: 42
  Transport: UdpMulticast

Creating DataReader...
Waiting for messages (start publisher with: cargo run --bin hello_world -- pub)

  [0] Received: "Hello from HDDS Rust!" (id=0)
  [1] Received: "Hello from HDDS Rust!" (id=1)
  ...
  [9] Received: "Hello from HDDS Rust!" (id=9)

Subscriber finished. Received 10 messages.

Cleanup complete.
```

## Key Concepts

1. **Participant**: The entry point for DDS communication. Creates topics, writers, and readers.

2. **DataWriter**: Publishes data samples to a topic.

3. **DataReader**: Subscribes to and receives data samples from a topic.

4. **WaitSet**: Efficient mechanism for waiting on multiple conditions (e.g., data available).

5. **Serialization**: Messages are serialized to CDR (Common Data Representation) format for wire transfer.

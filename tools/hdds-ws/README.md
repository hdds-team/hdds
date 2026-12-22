# hdds-ws - WebSocket Bridge for DDS

Connect web browsers to DDS topics in real-time using WebSocket.

`hdds-ws` is a lightweight bridge that allows JavaScript/TypeScript applications
to subscribe and publish to DDS topics through a simple JSON-based WebSocket protocol.

## Features

- **Real-time subscriptions** - Subscribe to DDS topics and receive live data
- **Publish from browser** - Send messages to DDS topics from web clients
- **Topic discovery** - List available topics in the DDS domain
- **QoS support** - Request reliability, durability and history depth per subscription
- **Access control** - Optional `--read-only` and `--allow-topic` flags for a bridge exposed to untrusted clients
- **Multi-client** - Broadcast data to multiple WebSocket connections
- **ROS2 compatible** - Automatic detection of ROS2 string message format
- **Embedded demo** - Built-in web UI for testing subscriptions

## Installation

### From source

```bash
cd tools/hdds-ws
cargo build --release
# Binary at: target/release/hdds-ws
```

### Using cargo

```bash
cargo install --path tools/hdds-ws
```

## Usage

### Start the bridge

```bash
# Default: port 9090, domain 0
hdds-ws

# Custom port and domain
hdds-ws --port 8080 --domain 42

# Full options
hdds-ws --port 9090 --bind 0.0.0.0 --domain 0 --name my-bridge --log-level debug
```

### CLI Options

| Option | Default | Description |
|--------|---------|-------------|
| `-p, --port` | `9090` | WebSocket server port |
| `-b, --bind` | `0.0.0.0` | Bind address |
| `-d, --domain` | `0` | DDS Domain ID |
| `--name` | `hdds-ws-bridge` | DDS Participant name |
| `--log-level` | `info` | Log level (trace, debug, info, warn, error) |
| `--max-clients` | `100` | Maximum concurrent WebSocket connections |
| `--read-only` | off | Refuse every `publish`; subscribing keeps working |
| `--allow-topic <NAME>` | none | Limit `subscribe` and `publish` to this topic name; repeatable |

### Access control

With no flag the bridge is open: any client may subscribe to and publish on any
topic of the domain. Two flags narrow that. They are independent and can be
combined.

**`--read-only`** refuses every `publish` message with the error code
`READ_ONLY`. `publish` is the only message of the protocol that writes to DDS
(it is also what creates a DDS writer), so a read-only bridge never creates a
writer and never writes a sample. `subscribe`, `unsubscribe`, `list_topics` and
`ping` work as usual. The first refused publish of a session is logged at warn
level; later ones in the same session are logged at debug level.

**`--allow-topic <NAME>`**, given once or several times, limits the topics a
client can use. When at least one is given:

- `subscribe` and `publish` on any other topic are refused with the error code
  `TOPIC_NOT_ALLOWED`, and nothing is created for them;
- `list_topics` reports only the allowed topics;
- the match is on the whole topic name, character for character. There are no
  wildcards, prefixes or case folding.

The first refused subscribe and the first refused publish of a session are each
logged at warn level; later ones in the same session are logged at debug level.

When both flags are given, a `publish` is answered with `READ_ONLY`, whatever
the topic.

```bash
# A bridge for a browser client that only reads two topics
hdds-ws --read-only --allow-topic positions --allow-topic scores
```

What these flags do not do: they do not authenticate clients, limit the rate of
requests or the size of a message, or restrict who can connect (`--max-clients`
only caps the number of connections; origin and access checks belong in a
reverse proxy). They apply to what a WebSocket client can ask the bridge to do
on the DDS domain, nothing else.

### Endpoints

| Endpoint | Description |
|----------|-------------|
| `ws://host:port/ws` | WebSocket connection |
| `http://host:port/` | Demo web page |
| `http://host:port/health` | Health check (JSON) |

## WebSocket Protocol

All messages are JSON-encoded. The protocol uses a `type` field to identify message kinds.

### Client -> Server Messages

#### Subscribe to a topic

```json
{
  "type": "subscribe",
  "topic": "temperature",
  "qos": {
    "reliability": "reliable",
    "durability": "transient_local",
    "history_depth": 10
  }
}
```

`qos` is optional. Supported values:
- `reliability`: `"reliable"` or `"best_effort"`
- `durability`: `"volatile"`, `"transient_local"`, `"transient"` or `"persistent"`
- `history_depth`: 1 to 1000, i.e. KEEP_LAST with that many samples

An unknown field or value is refused with `INVALID_QOS` rather than ignored,
so a misspelled policy cannot pass for an accepted one. Omitting `qos`, or
sending `{}`, keeps the DDS defaults: BEST_EFFORT, VOLATILE, KEEP_LAST(100).

Two things follow from DDS semantics and are worth knowing before asking for
a policy:

- **A stricter request can mean silence.** RELIABILITY and DURABILITY are
  request/offered policies: a reader asking for RELIABLE never matches a
  writer that only offers BEST_EFFORT, and receives nothing at all rather
  than a degraded stream. Ask for what the publisher offers.
- **RELIABLE is honoured up to the bridge, not past it.** DDS delivers
  reliably from the writer to the bridge, but the bridge fans each topic out
  to its WebSocket clients through a bounded channel. A client too slow to
  drain it is told so with a `SAMPLES_LOST` error naming how many samples
  were dropped; it is not silently starved, and it is not resent them.

Sessions asking for the same topic with the same policies share one DDS
reader. A session asking for anything other than VOLATILE gets its own,
because durability is honoured once, when a reader matches a writer: the
bridge cannot replay that history itself, since a raw sample carries no
instance identity, only bytes. Letting DDS do the replay keeps a keyed
topic's history correct, one sample per instance.

#### Unsubscribe from a topic

```json
{
  "type": "unsubscribe",
  "topic": "temperature"
}
```

#### Publish to a topic

```json
{
  "type": "publish",
  "topic": "commands",
  "data": {"action": "start", "value": 42}
}
```

A `data` object with no string member named `data` and no `_raw` member is sent
as its JSON text, which a reader of a structured type cannot decode. See
[What publish sends](#what-publish-sends).

For ROS2 `std_msgs/String` format, use:

```json
{
  "type": "publish",
  "topic": "chatter",
  "data": {"data": "Hello from browser!"}
}
```

#### What publish sends

The bridge turns the `data` object of a `publish` message into one CDR sample.
The first rule that applies decides the bytes:

1. A string member named `data` is sent as a CDR string, the shape of ROS2
   `std_msgs/String`. Other members are not sent.
2. A `_raw` member holding a base64 string is decoded, and its bytes are sent
   as they are.
3. Any other object is sent as one CDR string holding its JSON text.

The writer offers XCDR1. It has no type of its own: it announces the type name
of a reader already discovered on its topic, or `RawBytes` when none is known
yet. Rules 1 and 3 send a single string, never the fields of a structured type,
so the sample is not in the layout a reader of a structured type expects. Such a
reader can still match the writer: it then fails to decode the sample, or, if
the string's bytes happen to fit its layout, reads wrong values. Do not publish
to such a topic without `_raw`.

To publish a structured sample, encode it to CDR yourself and send the bytes
in `_raw`:

```json
{"type": "publish", "topic": "sensors/temperature", "data": {"_raw": "<base64 of the CDR bytes>"}}
```

When the bridge creates the writer for a topic and discovery already shows a
real type on that topic, it logs one warning naming the topic and the type. A
reader that appears later is not checked.

#### List available topics

```json
{"type": "list_topics"}
```

#### Ping (keepalive)

```json
{"type": "ping", "id": 12345}
```

### Server -> Client Messages

#### Welcome (sent on connection)

```json
{
  "type": "welcome",
  "version": "0.1.0",
  "domain": 0
}
```

#### Subscription confirmed

```json
{
  "type": "subscribed",
  "topic": "temperature",
  "subscription_id": "sub_abc123"
}
```

#### Unsubscription confirmed

```json
{
  "type": "unsubscribed",
  "topic": "temperature"
}
```

#### Data received

```json
{
  "type": "data",
  "topic": "temperature",
  "subscription_id": "sub_abc123",
  "sample": {"value": 23.5, "unit": "celsius"},
  "info": {
    "source_timestamp_ms": 1704567890123,
    "reception_timestamp_ms": 1704567890150,
    "sequence": 42,
    "writer_guid": "01.02.03.04..."
  }
}
```

#### Publish confirmed

```json
{
  "type": "published",
  "topic": "commands",
  "sequence": 1
}
```

#### Topics list

```json
{
  "type": "topics",
  "topics": [
    {"name": "temperature", "type_name": "SensorData", "subscribers": 2, "publishers": 1},
    {"name": "commands", "type_name": "Command", "subscribers": 0, "publishers": 3}
  ]
}
```

#### Pong response

```json
{"type": "pong", "id": 12345}
```

#### Error

```json
{
  "type": "error",
  "code": "TOPIC_NOT_FOUND",
  "message": "Topic 'xyz' does not exist",
  "topic": "xyz"
}
```

Error codes: `INVALID_MESSAGE`, `TOPIC_NOT_FOUND`, `ALREADY_SUBSCRIBED`, `NOT_SUBSCRIBED`, `PUBLISH_FAILED`, `INVALID_QOS`, `SAMPLES_LOST`, `READ_ONLY`, `TOPIC_NOT_ALLOWED`, `INTERNAL_ERROR`, `RATE_LIMITED`

## JavaScript Client Example

### Basic usage

```javascript
const ws = new WebSocket('ws://localhost:9090/ws');

ws.onopen = () => {
  console.log('Connected to HDDS bridge');

  // Subscribe to a topic
  ws.send(JSON.stringify({
    type: 'subscribe',
    topic: 'temperature'
  }));
};

ws.onmessage = (event) => {
  const msg = JSON.parse(event.data);

  switch (msg.type) {
    case 'welcome':
      console.log(`Connected to domain ${msg.domain}`);
      break;
    case 'data':
      console.log(`[${msg.topic}] ${JSON.stringify(msg.sample)}`);
      break;
    case 'error':
      console.error(`Error: ${msg.message}`);
      break;
  }
};

// Publish a message
function publish(topic, data) {
  ws.send(JSON.stringify({ type: 'publish', topic, data }));
}
```

### TypeScript with reconnection

```typescript
interface WsMessage {
  type: string;
  topic?: string;
  sample?: unknown;
  info?: SampleInfo;
  error?: string;
}

interface SampleInfo {
  source_timestamp_ms?: number;
  reception_timestamp_ms?: number;
  sequence?: number;
  writer_guid?: string;
}

class DdsClient {
  private ws: WebSocket | null = null;
  private subscriptions = new Map<string, (data: unknown) => void>();

  constructor(private url: string) {
    this.connect();
  }

  private connect() {
    this.ws = new WebSocket(this.url);

    this.ws.onopen = () => {
      // Re-subscribe to all topics
      for (const topic of this.subscriptions.keys()) {
        this.ws?.send(JSON.stringify({ type: 'subscribe', topic }));
      }
    };

    this.ws.onmessage = (event) => {
      const msg: WsMessage = JSON.parse(event.data);
      if (msg.type === 'data' && msg.topic) {
        const handler = this.subscriptions.get(msg.topic);
        handler?.(msg.sample);
      }
    };

    this.ws.onclose = () => {
      setTimeout(() => this.connect(), 3000);
    };
  }

  subscribe<T>(topic: string, handler: (data: T) => void) {
    this.subscriptions.set(topic, handler as (data: unknown) => void);
    this.ws?.send(JSON.stringify({ type: 'subscribe', topic }));
  }

  publish(topic: string, data: unknown) {
    this.ws?.send(JSON.stringify({ type: 'publish', topic, data }));
  }
}

// Usage
const client = new DdsClient('ws://localhost:9090/ws');

client.subscribe<{value: number}>('temperature', (data) => {
  console.log(`Temperature: ${data.value}`);
});
```

## Integration with hdds_gen TypeScript types

Generate TypeScript types from your IDL:

```bash
idl-gen gen typescript sensors.idl -o types.ts
```

Use generated types with hdds-ws:

```typescript
import { SensorReading, encodeSensorReading, decodeSensorReading } from './types';

// Subscribe with type safety
client.subscribe<SensorReading>('sensors/temperature', (reading) => {
  console.log(`Sensor ${reading.sensor_id}: ${reading.value} at ${reading.timestamp}`);
});
```

The `publish` method of the client above sends an object as JSON text, which a
`SensorReading` reader cannot decode. To publish a structured sample, encode
its CDR bytes yourself and send them in `_raw` (see
[What publish sends](#what-publish-sends)).

## Health Check

```bash
curl http://localhost:9090/health
```

Response:

```json
{
  "status": "ok",
  "version": "0.1.0",
  "domain": 0,
  "clients": 3,
  "max_clients": 100
}
```

## Architecture

```
Browser/Node.js  --WebSocket-->  hdds-ws  --DDS/RTPS-->  Other DDS Participants
     |                              |
     |  JSON messages               |  CDR2 encoding
     |                              |
     +------------------------------+
```

The bridge:
1. Creates a DDS DomainParticipant on startup
2. Manages RawDataReader/RawDataWriter for each subscribed/published topic
3. Converts between JSON (WebSocket) and CDR2 (DDS wire format)
4. Broadcasts received DDS samples to all subscribed WebSocket clients

## Deployment

### Docker

```dockerfile
FROM rust:1.75-slim as builder
WORKDIR /app
COPY . .
RUN cargo build --release -p hdds-ws

FROM debian:bookworm-slim
COPY --from=builder /app/target/release/hdds-ws /usr/local/bin/
EXPOSE 9090
CMD ["hdds-ws", "--bind", "0.0.0.0"]
```

### Reverse proxy (nginx)

```nginx
location /dds/ {
    proxy_pass http://localhost:9090/;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_read_timeout 86400;
}
```

### With TLS (using external termination)

For production, terminate TLS at a reverse proxy (nginx, caddy, etc.) and proxy to hdds-ws over localhost.

## Interoperability

hdds-ws works with any DDS/RTPS implementation:
- Other HDDS participants (Rust, Python, C++, C)
- ROS2 nodes (via rmw_hdds or any ROS2 DDS middleware)
- FastDDS, CycloneDDS, OpenDDS

The subscribe path decodes a topic with the type its writers announce, when
discovery supplies that type. The publish path does not encode structured types:
it sends raw CDR bytes that readers of a structured type cannot decode (see
[What publish sends](#what-publish-sends)). For best results, use types
generated by `idl-gen`.

## License

Apache-2.0 OR MIT

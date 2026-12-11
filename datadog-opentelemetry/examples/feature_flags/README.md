# Feature flags sample

A small program that evaluates Datadog feature flags through
[OpenFeature](https://openfeature.dev) with the `feature-flags` cargo feature
of `datadog-opentelemetry`.

Every two seconds it evaluates two flags for four users and prints the table
whenever a value changes:

| Flag           | Type    | Behaviour                                             |
|----------------|---------|-------------------------------------------------------|
| `new-checkout` | boolean | `true` for users whose `country` is `FR` or `DE`      |
| `button-color` | string  | 50/50 `blue`/`green` experiment, split on the user id |

Each evaluation also records an *exposure* (which user saw which variant).
Exposures are deduplicated and sent to the Agent once a second.

There are two ways to run it:

- [With the test agent](#option-1-test-agent-no-datadog-account): no Datadog
  account needed, everything stays on your machine.
- [With a real Datadog Agent](#option-2-real-datadog-agent): flags you create in
  the Datadog UI.

Run all commands from the repository root.

## Option 1: test agent (no Datadog account)

The [Datadog APM test agent](https://github.com/DataDog/dd-apm-test-agent)
stands in for the Agent: it serves the flag configuration through Remote
Configuration and records the exposures it receives.

Requirements: Docker, `curl` and `python3`.

### 1. Start the test agent and give it flags

```sh
cd datadog-opentelemetry/examples/feature_flags
./scripts/start-test-agent.sh
./scripts/stage-flags.sh v1
cd -
```

`flags/v1.json` is the flag configuration, in the same format Datadog
delivers.

### 2. Run the sample

```sh
DD_REMOTE_CONFIG_POLL_INTERVAL_SECONDS=1 cargo run -p feature_flags
```

The sample runs for two minutes; pass a number of iterations to change that,
for example `cargo run -p feature_flags -- 10`. You should see:

```text
user   country new-checkout                 button-color
alice  FR      true (TargetingMatch)        green (Split)
bob    US      false (Static)               blue (Split)
carol  US      false (Static)               green (Split)
dave   DE      true (TargetingMatch)        green (Split)
```

### 3. Change a flag while it runs

In a second terminal, roll `new-checkout` out to everyone:

```sh
datadog-opentelemetry/examples/feature_flags/scripts/stage-flags.sh v2
```

Within a second or two the sample prints `new-checkout` as `true` for every
user. Run `stage-flags.sh v1` to roll it back.

### 4. Look at the exposures

```sh
datadog-opentelemetry/examples/feature_flags/scripts/show-exposures.sh
```

```text
feature-flags-sample: new-checkout  subject=alice  variant=on     allocation=beta-countries
feature-flags-sample: button-color  subject=alice  variant=green  allocation=button-color-experiment
...
feature-flags-sample: new-checkout  subject=bob    variant=on     allocation=general-availability
12 exposure(s) received
```

Each user gets one exposure per flag and variant, even though the sample
evaluates every two seconds. Changing a user's variant (step 3) produces a new
exposure.

### 5. Clean up

```sh
docker rm -f dd-test-agent
```

## Option 2: real Datadog Agent

1. Run a Datadog Agent on `localhost:8126` with Remote Configuration enabled.
   Your organization needs Feature Flags, and the API key needs Remote
   Configuration (Organization Settings, API Keys). In Docker:

   ```sh
   docker run -d --name dd-agent \
     -e DD_API_KEY=<your-api-key> \
     -e DD_SITE=datadoghq.com \
     -e DD_HOSTNAME=local-dev \
     -e DD_APM_ENABLED=true \
     -e DD_APM_NON_LOCAL_TRAFFIC=true \
     -e DD_REMOTE_CONFIGURATION_ENABLED=true \
     -p 8126:8126 \
     gcr.io/datadoghq/agent:7
   ```

   Set `DD_SITE` to your organization's site. `DD_HOSTNAME` is required on
   Docker Desktop, where the Agent cannot detect a hostname and exits. The
   Agent is ready when its logs show `Remote Configuration is enabled for this
   organization and agent`.
2. In Datadog, create the flags for the `feature-flags-sample` service and
   your environment:
   - `new-checkout`: boolean, with a targeting rule on the `country` attribute;
   - `button-color`: string, with variants `blue` and `green`.

   You can use any flags: change the keys in `src/main.rs`.
3. Run the sample with your environment. The longer initialization timeout
   lets the first configuration arrive before the first evaluation:

   ```sh
   DD_ENV=dev DD_EXPERIMENTAL_FLAGGING_PROVIDER_INITIALIZATION_TIMEOUT_MS=60000 \
     cargo run -p feature_flags
   ```

4. Change the flags in Datadog and watch the output follow. Expect up to about
   a minute: the Agent fetches Remote Configuration from Datadog roughly every
   50 seconds, and the tracer polls the Agent every 5 seconds. Exposures show
   up on each flag's page in Datadog.
5. Clean up with `docker rm -f dd-agent`.

## Troubleshooting

- **Every value is a default with `ProviderNotReady`.** No flag configuration
  arrived. Check that the Agent (or test agent) is reachable on
  `localhost:8126`, or set `DD_TRACE_AGENT_URL`. With the test agent, run
  `stage-flags.sh` before or while the sample runs.
- **The sample waits 10 seconds at startup.** The provider waits up to
  `DD_EXPERIMENTAL_FLAGGING_PROVIDER_INITIALIZATION_TIMEOUT_MS` (10000 by
  default) for a first configuration, then keeps going with default values and
  recovers when a configuration arrives.
- **More detail.** `DD_LOG_LEVEL=debug` logs Remote Configuration updates and
  exposure delivery.
- **Turning things off.** `DD_FEATURE_FLAGS_ENABLED=false` stops fetching flags.
  `DD_FEATURE_FLAGS_EXPOSURES_DATADOG_LOGGING_ENABLED=false` stops sending
  exposures.

# ssh-agent-cycler

A proxy SSH agent that works around the `MaxAuthTries` limit by cycling through keys in batches.

## The Problem

SSH servers enforce a `MaxAuthTries` limit (default: 6) on authentication attempts per connection. When your SSH agent (e.g. 1Password) holds more keys than this limit, the server disconnects before all keys are tried — even if the correct key is key #7 or later.

The standard advice is to configure `IdentityFile` per host in `~/.ssh/config`, but this doesn't help when:

- You don't control the SSH client (e.g. TablePlus, database GUIs, other tools that embed SSH)
- You don't want to maintain per-host key mappings
- You don't control the server's `MaxAuthTries`

## The Solution

`ssh-agent-cycler` sits between your SSH clients and your real agent as a proxy:

```
SSH Client → ssh-agent-cycler → 1Password / real agent
```

It implements the SSH agent protocol and intercepts key listing requests, returning only a batch of keys (default: 6) per connection. Each failed connection advances to the next batch, cycling through all keys.

### Smart Key Prioritization

The cycler tracks which keys are successfully used by each program (by process name). On subsequent connections, keys are sorted by use count — most frequently used keys first. After a successful signing, the cycle resets so the next connection starts from the top.

This means the correct key is almost always in the first batch, with no manual configuration.

History is persisted to `~/.ssh/agent-cycler-history.json`.

## Installation

### Build

```sh
cargo build --release
```

### macOS LaunchAgent

Create `~/Library/LaunchAgents/com.ssh-agent-cycler.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.ssh-agent-cycler</string>
    <key>ProgramArguments</key>
    <array>
        <string>/path/to/ssh-agent-cycler</string>
        <string>--real-sock</string>
        <string>/Users/YOU/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/tmp/ssh-agent-cycler.log</string>
    <key>StandardErrorPath</key>
    <string>/tmp/ssh-agent-cycler.log</string>
</dict>
</plist>
```

Then point SSH at the proxy in `~/.ssh/config`:

```
Host *
    IdentityAgent "~/.ssh/agent-cycler.sock"
```

For non-SSH apps (TablePlus, etc.), set `SSH_AUTH_SOCK` globally:

```sh
launchctl setenv SSH_AUTH_SOCK ~/.ssh/agent-cycler.sock
```

### Load

```sh
launchctl load -w ~/Library/LaunchAgents/com.ssh-agent-cycler.plist
```

## Usage

```
ssh-agent-cycler [OPTIONS]

Options:
  --real-sock <path>   Path to real agent (default: $REAL_SSH_AUTH_SOCK or $SSH_AUTH_SOCK)
  --proxy-sock <path>  Proxy socket path (default: ~/.ssh/agent-cycler.sock)
  --batch-size <n>     Keys per batch (default: 6)
```

## Logs

```
2026-04-27T19:25:25.585Z [cycler] Connection from ssh (pid 68232): serving 6 of 10 keys (1 prioritized) — ["GitHub JonathanGawrych", ...]
2026-04-27T19:25:25.714Z [cycler] Sign request from ssh (pid 68232): GitHub JonathanGawrych
```

On macOS, logs include the connecting process name and PID via `LOCAL_PEERPID`.

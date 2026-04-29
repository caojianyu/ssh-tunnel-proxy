# SSH Tunnel Proxy

A SSH tunnel proxy tool developed in Rust and egui, providing a graphical interface for managing SSH port forwarding configurations.

## Features

- **Graphical Interface**: Modern GUI application built with egui
- **Multi-Profile Management**: Support saving and managing multiple SSH configuration profiles
- **Port Forwarding**: Support configuring multiple local-to-remote port forwarding rules
- **Secure Storage**: Passwords are encrypted and stored using device keys
- **Auto-Save**: Configurations are automatically saved locally after changes
- **Real-Time Logs**: Display tunnel operation logs for easy debugging and monitoring
- **One-Click Connection**: Quickly start or stop SSH tunnels

## Dependencies

- Rust 1.56+
- OpenSSL (system library)
- Windows/macOS/Linux

## Build Instructions

```bash
# Clone the project
git clone https://gitee.com/caojianyu/ssh-tunnel-proxy.git
cd ssh-tunnel-proxy

# Build the project
cargo build --release
```

## Usage Guide

### 1. Add Configuration

Fill in the SSH connection details in the interface:
- **Profile Name**: Identifier name for the configuration
- **Host**: SSH server address
- **Port**: SSH port (default: 22)
- **Username**: SSH username
- **Password/Private Key**: Authentication credentials
- **Local Port**: Local listening port
- **Remote Address**: Target remote address
- **Remote Port**: Target remote port

### 2. Port Mapping

Add multiple port forwarding rules, each including:
- Local listening address and port
- Remote target address and port

### 3. Start Tunnel

After selecting a configuration profile, click the "Start Tunnel" button to establish the SSH connection.

### 4. Export/Import Configuration

Support exporting configurations in text format for easy backup and sharing.

## Configuration Notes

Configuration files are saved by default in the user data directory, with passwords encrypted before storage.

## Technology Stack

- **UI Framework**: egui
- **SSH Library**: ssh2
- **Networking**: tokio
- **Serialization**: serde

## License

MIT License
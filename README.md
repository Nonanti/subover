# SubOver

Fast and efficient subdomain takeover vulnerability scanner written in Rust. Designed for bug bounty hunters and security researchers.

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-%3E%3D1.70-orange.svg)](https://rust-lang.org/)
[![Platform](https://img.shields.io/badge/platform-linux%20%7C%20macos%20%7C%20windows-lightgrey)](https://github.com/Nonantiy/subover)

## Installation
### Quick Install

Using the install script:
```bash
curl -sSL https://raw.githubusercontent.com/Nonantiy/subover/main/install.sh | bash
```

### Build from Source

```bash
git clone https://github.com/Nonantiy/subover.git
cd subover

cargo build --release

./target/release/subover --help
```

### Docker

```bash
docker build -t subover .

docker run --rm subover -d example.com
```

### System-wide Installation

```bash
sudo cp ./target/release/subover /usr/local/bin/
sudo chmod +x /usr/local/bin/subover
```

## Usage

### Basic Scan

```bash
subover -d example.com
```

### Advanced Usage

```bash
subover -d target.com \
    --use-apis \              # Use external APIs for enumeration
    --verify \                # Perform HTTP verification
    -w wordlist.txt \         # Custom wordlist
    -t 100 \                  # 100 concurrent threads
    --timeout 15 \            # 15 second timeout
    -o results.txt \          # Save results to file
    -v                        # Verbose output
```

### Options

```
OPTIONS:
    -d, --domain <DOMAIN>        Target domain to scan
    -w, --wordlist <FILE>        Wordlist file for subdomain enumeration
    -t, --threads <NUM>          Number of concurrent threads (default: 100)
    -o, --output <FILE>          Output file path
    -j, --json                   Output in JSON format
    -v, --verbose                Verbose output
        --timeout <SECS>         HTTP request timeout in seconds (default: 10)
        --service <SERVICE>      Check for specific service takeover
        --use-apis               Use external APIs for subdomain enumeration
        --verify                 Verify takeover with HTTP requests
    -h, --help                   Print help
    -V, --version                Print version
```

## Examples

### Check Single Domain
```bash
subover -d hackerone.com
```

### Bug Bounty Mode
```bash
subover -d target.com --use-apis --verify -t 150 -o takeover.txt
```

### JSON Output for Automation
```bash
subover -d example.com -j -o results.json
```

### Custom Wordlist
```bash
subover -d example.com -w custom-wordlist.txt
```

### Verbose Mode with Deep Scan
```bash
subover -d example.com --verify -v
```

## Screenshots

### Scanning Process
![SubOver Scanning](img/scanning.png)
*Real-time scanning with progress indicators showing subdomain enumeration, DNS resolution, and vulnerability detection phases*

### Vulnerability Detection Results
![SubOver Results](img/results.png)
*Detailed vulnerability report showing detected subdomain takeover vulnerabilities with severity levels*

## License

MIT License - See [LICENSE](LICENSE) file for details.

## Acknowledgments

- Inspired by [SubZy](https://github.com/PentestPad/subzy) and similar tools
- Fingerprint database based on [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz)

## Author

Created for bug bounty hunters and security researchers.

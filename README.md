# VulnHunter GitHub Action

[![GitHub Release](https://img.shields.io/github/v/release/kingclaw/vulnhunter-action)](https://github.com/kingclaw/vulnhunter-action/releases)
[![GitHub Issues](https://img.shields.io/github/issues/kingclaw/vulnhunter-action)](https://github.com/kingclaw/vulnhunter-action/issues)
[![License](https://img.shields.io/github/license/kingclaw/vulnhunter-action)](LICENSE)
[![Security](https://img.shields.io/badge/security-VulnHunter-red)](https://vulnhunter.kingclaw.tech)

GitHub Action for scanning code vulnerabilities using [VulnHunter](https://vulnhunter.kingclaw.tech). Integrates seamlessly with GitHub's security features including code scanning alerts and pull request checks.

## 🚀 Features

- **Multi-language support**: JavaScript, TypeScript, Python, Solidity, Go, Rust, Java, C/C++, PHP, Ruby, C#, Swift, Kotlin, Scala
- **SARIF integration**: Native GitHub Code Scanning support
- **Flexible configuration**: Customize paths, severity thresholds, and output formats
- **PR annotations**: Inline security annotations on pull requests
- **Rich summaries**: Detailed scan results in GitHub Actions summary

## 📋 Usage

### Basic Setup

```yaml
name: Security Scan
on: [push, pull_request]

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout code
        uses: actions/checkout@v4
        
      - name: Run VulnHunter scan
        uses: kingclaw/vulnhunter-action@v1
        with:
          api-key: ${{ secrets.VULNHUNTER_API_KEY }}
```

### Advanced Configuration

```yaml
name: Security Scan
on: [push, pull_request]

jobs:
  security:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write  # Required for SARIF upload
      
    steps:
      - name: Checkout code
        uses: actions/checkout@v4
        
      - name: Run VulnHunter scan
        uses: kingclaw/vulnhunter-action@v1
        with:
          api-key: ${{ secrets.VULNHUNTER_API_KEY }}
          path: './src'
          fail-on: 'high'
          format: 'sarif'
          languages: 'js,ts,py'
          max-file-size: '100000'
          
      - name: Upload SARIF results
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: vulnhunter-results.sarif
```

### Multiple Path Scanning

```yaml
name: Multi-Path Security Scan
on: [push, pull_request]

jobs:
  security:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        path: ['./frontend', './backend', './contracts']
        
    steps:
      - name: Checkout code
        uses: actions/checkout@v4
        
      - name: Scan ${{ matrix.path }}
        uses: kingclaw/vulnhunter-action@v1
        with:
          api-key: ${{ secrets.VULNHUNTER_API_KEY }}
          path: ${{ matrix.path }}
          format: 'sarif'
          
      - name: Upload SARIF for ${{ matrix.path }}
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: vulnhunter-results.sarif
          category: vulnhunter-${{ matrix.path }}
```

## ⚙️ Inputs

| Input | Required | Default | Description |
|-------|----------|---------|-------------|
| `api-key` | ✅ Yes | - | VulnHunter API key (store in repository secrets) |
| `path` | No | `.` | Path to scan (supports glob patterns) |
| `fail-on` | No | `high` | Minimum severity to fail the check (`critical`, `high`, `medium`, `low`, `never`) |
| `format` | No | `table` | Output format (`table`, `json`, `sarif`) |
| `languages` | No | `auto` | Comma-separated language filter (`js,ts,py,sol` or `auto` for all) |
| `max-file-size` | No | `50000` | Maximum file size in bytes to scan |

## 📤 Outputs

| Output | Description |
|--------|-------------|
| `total` | Total number of vulnerabilities found |
| `critical` | Number of critical severity vulnerabilities |
| `high` | Number of high severity vulnerabilities |
| `medium` | Number of medium severity vulnerabilities |
| `low` | Number of low severity vulnerabilities |
| `results-path` | Path to the generated results file |

## 📋 Supported Languages

The action automatically detects and scans files with these extensions:

| Language | Extensions |
|----------|------------|
| JavaScript | `.js`, `.jsx` |
| TypeScript | `.ts`, `.tsx` |
| Python | `.py` |
| Solidity | `.sol` |
| Go | `.go` |
| Rust | `.rs` |
| Java | `.java` |
| C/C++ | `.c`, `.cpp`, `.cc`, `.cxx`, `.h`, `.hpp` |
| PHP | `.php` |
| Ruby | `.rb` |
| C# | `.cs` |
| Swift | `.swift` |
| Kotlin | `.kt` |
| Scala | `.scala` |

## 🔧 Getting Started

1. **Get your API key**: Sign up at [vulnhunter.kingclaw.tech](https://vulnhunter.kingclaw.tech) to get your API key

2. **Add the secret**: Go to your repository settings → Secrets and variables → Actions, and add a new secret named `VULNHUNTER_API_KEY` with your API key

3. **Create workflow**: Add a `.github/workflows/vulnhunter.yml` file with the basic usage example above

4. **Enable code scanning** (optional): For SARIF integration, ensure "Code scanning alerts" are enabled in your repository settings under Security

## 📊 Example Output

The action provides rich feedback including:

- **Pull request annotations** for critical and high severity issues
- **Detailed summary** with vulnerability breakdown by severity
- **SARIF reports** for GitHub Code Scanning integration
- **JSON export** for custom processing

## 🛡️ Security & Privacy

- **Secure transmission**: All code is sent over HTTPS
- **API key protection**: Uses GitHub secrets for secure API key storage  
- **No data retention**: VulnHunter processes code in memory and doesn't store it
- **Open source**: This action's source code is fully auditable

## 🔗 Links

- [VulnHunter Web Interface](https://vulnhunter.kingclaw.tech)
- [API Documentation](https://vulnhunter.kingclaw.tech/docs)
- [GitHub Action Marketplace](https://github.com/marketplace/actions/vulnhunter-security-scan)
- [Report Issues](https://github.com/kingclaw/vulnhunter-action/issues)

## 📄 License

MIT License - see [LICENSE](LICENSE) file for details.

---

**Built with ❤️ by [KingClaw](https://github.com/kingclaw)**
# data.xaostech.io

<p align="center">
  <a href="https://github.com/XAOSTECH/data.xaostech.io"><img alt="GitHub repo" src="https://img.shields.io/badge/GitHub-XAOSTECH%2Fdata.xaostech.io-181717?style=for-the-badge&logo=github"></a>
  <a href="https://github.com/XAOSTECH/data.xaostech.io/releases"><img alt="GitHub release" src="https://img.shields.io/github/v/release/XAOSTECH/data.xaostech.io?style=for-the-badge&logo=semantic-release&color=blue"></a>
  <a href="https://github.com/XAOSTECH/data.xaostech.io/blob/main/LICENSE"><img alt="Licence" src="https://img.shields.io/badge/licence-GPL--3.0-green?style=for-the-badge"></a>
</p>

<p align="center">
  <a href="https://github.com/XAOSTECH/data.xaostech.io/actions">
    <img alt="CI Status" src="https://github.com/XAOSTECH/data.xaostech.io/actions/workflows/bash-lint.yml/badge.svg?branch=Main>
  </a>
  <a href="https://github.com/XAOSTECH/data.xaostech.io/issues">
    <img alt="Issues" src="https://img.shields.io/github/issues/XAOSTECH/data.xaostech.io?style=flat-square&logo=github&color=yellow">
  </a>
  <a href="https://github.com/XAOSTECH/data.xaostech.io/pulls">
    <img alt="Pull Requests" src="https://img.shields.io/github/issues-pr/XAOSTECH/data.xaostech.io?style=flat-square&logo=github&color=purple">
  </a>
  <a href="https://github.com/XAOSTECH/data.xaostech.io/stargazers">
    <img alt="Stars" src="https://img.shields.io/github/stars/XAOSTECH/data.xaostech.io?style=flat-square&logo=github&color=gold">
  </a>
  <a href="https://github.com/XAOSTECH/data.xaostech.io/network/members">
    <img alt="Forks" src="https://img.shields.io/github/forks/XAOSTECH/data.xaostech.io?style=flat-square&logo=github">
  </a>
</p>

<p align="center">
  <img alt="Last Commit" src="https://img.shields.io/github/last-commit/XAOSTECH/data.xaostech.io?style=flat-square&logo=git&color=blue">
  <img alt="Repo Size" src="https://img.shields.io/github/repo-size/XAOSTECH/data.xaostech.io?style=flat-square&logo=files&color=teal">
  <img alt="Code Size" src="https://img.shields.io/github/languages/code-size/XAOSTECH/data.xaostech.io?style=flat-square&logo=files&color=orange">
  <img alt="Contributors" src="https://img.shields.io/github/contributors/XAOSTECH/data.xaostech.io?style=flat-square&logo=github&color=green">
</p>

<p align="center">
  <img alt="Stability" src="https://img.shields.io/badge/stability-stable-green?style=flat-square">
  <img alt="Maintenance" src="https://img.shields.io/maintenance/yes/2025?style=flat-square">
</p>

---

<p align="center">
  <b>data worker</b>
</p>

---

## 📋 Table of Contents

- [Overview](#-overview)
- [Features](#-features)
- [Installation](#-installation)
- [Usage](#-usage)
- [Configuration](#-configuration)
- [Documentation](#-documentation)
- [Contributing](#-contributing)
- [Roadmap](#-roadmap)
- [Support](#-support)
- [Licence](#-licence)
- [Acknowledgements](#-acknowledgements)

---

## 🔍 Overview

Centralized **privacy & data management** service:
- ✅ GDPR-compliant consent management
- ✅ Centralized media storage (R2) with quota tracking
- ✅ Data subject rights (access, export, deletion)
- ✅ Privacy policies and session management

### Why data.xaostech.io?

Separating **data handling** keeps other workers focused on business logic. This worker owns:
- **Privacy**: SameSite=Strict cookies, consent audit trails
- **Media**: R2 storage, quota enforcement, soft deletes
- **Compliance**: GDPR Art. 7, 15, 17 implementation

---

## ✨ Features

- � **GDPR Consent** - Explicit opt-in (analytics, marketing, functional)
- 💾 **Media Storage** - Centralized R2 with quota tracking (10GB free tier)
- 📤 **Data Export** - GDPR Art. 15 access requests (JSON)
- 🗑️ **Account Deletion** - GDPR Art. 17 with 30-day grace period
- 📋 **Audit Logging** - Compliance trail for all data operations
- 🔒 **SameSite=Strict** - Domain-wide cookie security

---

## 📥 Installation

### Prerequisites

- Node.js 18+
- Cloudflare account with Workers
- D1 database, R2 bucket, KV namespace

### Quick Start

```bash
# Clone the repository
git clone https://github.com/XAOSTECH/data.xaostech.io.git
cd data.xaostech.io

# Install dependencies
npm install

# Local development
npm run dev

# Deploy to production
npm run deploy
```
cd data.xaostech.io

# Run installation
./install.sh

# Or manual installation
{{MANUAL_INSTALL_STEPS}}
```

### Package Managers

```bash
# npm
npm install {{PACKAGE_NAME}}

# yarn
yarn add {{PACKAGE_NAME}}

# apt (Debian/Ubuntu)
sudo apt install {{PACKAGE_NAME}}

# brew (macOS)
brew install {{PACKAGE_NAME}}
```

---

## 🚀 Usage

### Basic Usage

```bash
{{BASIC_USAGE_EXAMPLE}}
```

### Advanced Usage

```bash
{{ADVANCED_USAGE_EXAMPLE}}
```

### Examples

<details>
<summary>📘 Example 1: {{EXAMPLE_1_TITLE}}</summary>

```bash
{{EXAMPLE_1_CODE}}
```

</details>

<details>
<summary>📗 Example 2: {{EXAMPLE_2_TITLE}}</summary>

```bash
{{EXAMPLE_2_CODE}}
```

</details>

---

## ⚙️ Configuration

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `{{ENV_VAR_1}}` | {{ENV_VAR_1_DESC}} | `{{ENV_VAR_1_DEFAULT}}` |
| `{{ENV_VAR_2}}` | {{ENV_VAR_2_DESC}} | `{{ENV_VAR_2_DEFAULT}}` |

### Configuration File

```yaml
# config.yml
{{CONFIG_FILE_EXAMPLE}}
```

---

## 📚 Documentation

| Document | Description |
|----------|-------------|
| [📖 Getting Started](docs/GETTING_STARTED.md) | Quick start guide |
| [📋 API Reference](docs/API.md) | Complete API documentation |
| [🔧 Configuration](docs/CONFIGURATION.md) | Configuration options |
| [❓ FAQ](docs/FAQ.md) | Frequently asked questions |

---

## 🤝 Contributing

Contributions are welcome! Please read our [Contributing Guidelines](CONTRIBUTING.md) before submitting PRs.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

See also: [Code of Conduct](CODE_OF_CONDUCT.md) | [Security Policy](SECURITY.md)

---

## 🗺️ Roadmap

- [x] {{COMPLETED_FEATURE_1}}
- [x] {{COMPLETED_FEATURE_2}}
- [ ] {{PLANNED_FEATURE_1}}
- [ ] {{PLANNED_FEATURE_2}}
- [ ] {{PLANNED_FEATURE_3}}

See the [open issues](https://github.com/XAOSTECH/data.xaostech.io/issues) for a full list of proposed features and known issues.

---

## 💬 Support

- 📧 **Email**: {{SUPPORT_EMAIL}}
- 💻 **Issues**: [GitHub Issues](https://github.com/XAOSTECH/data.xaostech.io/issues)
- 💬 **Discussions**: [GitHub Discussions](https://github.com/XAOSTECH/data.xaostech.io/discussions)
- 📝 **Wiki**: [GitHub Wiki](https://github.com/XAOSTECH/data.xaostech.io/wiki)

---

## 📄 Licence

Distributed under the GPL-3.0 License. See [`LICENSE`](LICENSE) for more information.

---

## 🙏 Acknowledgements

- {{ACKNOWLEDGMENT_1}}
- {{ACKNOWLEDGMENT_2}}
- {{ACKNOWLEDGMENT_3}}

---

<p align="center">
  <a href="https://github.com/XAOSTECH">
    <img src="https://img.shields.io/badge/Made%20with%20%E2%9D%A4%EF%B8%8F%20by-XAOSTECH-red?style=for-the-badge">
  </a>
</p>

<p align="center">
  <a href="#data.xaostech.io">⬆️ Back to Top</a>
</p>

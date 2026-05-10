# Contributing to AI Agent Passport

Thank you for your interest in contributing. This is an open standard proposal and we welcome input from developers, platform operators, AI labs, and security researchers.

---

## Ways to Contribute

### 1. Spec Feedback (most valuable right now)

We're in the RFC phase. The most useful contributions are:

- Real-world use cases the spec doesn't handle well
- Edge cases in the verification flow
- Security vulnerabilities or gaps in the threat model
- Alternative approaches to specific design decisions

Open an issue with the label `spec-feedback`.

### 2. Spec Change Proposals

To propose a change to the specification:

1. Open an issue with the title: `[SCP] Your proposal title`
2. Describe the problem the change solves
3. Describe the proposed change
4. Note any backwards-compatibility implications
5. If consensus is reached, submit a PR against `docs/SPECIFICATION.md`

### 3. SDK Contributions

- Bug fixes and improvements to the Python or Node.js SDKs are welcome
- New SDK implementations (Go, Rust, Java) are very welcome — open an issue first to coordinate
- All SDK code must include tests

### 4. Security Research

See [SECURITY.md](docs/SECURITY.md) for how to report vulnerabilities.

---

## Development Setup

```bash
git clone https://github.com/your-org/ai-agent-passport
cd ai-agent-passport

# Python SDK
cd sdk/python
pip install -r requirements.txt
pytest

# Node.js SDK
cd sdk/node
npm install
npm test
```

---

## Pull Request Guidelines

- Keep PRs focused — one change per PR
- For spec changes, reference the issue number and link to the discussion
- For SDK changes, include tests
- Update relevant documentation

---

## Code of Conduct

Be direct, be respectful, be constructive. This is a technical project.

---

## Licence

By contributing, you agree your contributions will be licensed under the project's CC BY 4.0 (spec) and MIT (code) licences.

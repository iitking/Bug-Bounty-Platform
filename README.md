<div align="center">

# 🐛 Bug Bounty Platform

[![Python](https://img.shields.io/badge/Python-3.12+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org)
[![React](https://img.shields.io/badge/React-19-61DAFB?style=for-the-badge&logo=react&logoColor=black)](https://react.dev)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-18-336791?style=for-the-badge&logo=postgresql&logoColor=white)](https://www.postgresql.org)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=for-the-badge&logo=docker)](https://www.docker.com)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple?style=for-the-badge)](https://www.gnu.org/licenses/agpl-3.0)

**Production-ready enterprise bug bounty platform with role-based access, CVSS scoring, duplicate detection, and full vulnerability triage workflows.**

</div>

---

## 🚀 Why This Project Stands Out

> Platforms like HackerOne and Bugcrowd are closed SaaS systems. This is a **fully self-hosted, enterprise-grade alternative** you can deploy and own — built with the same patterns used by security operations teams at scale.

- **End-to-end vulnerability lifecycle** — submission → triage → payout in one platform
- **Intelligent duplicate detection** — multi-signal fuzzy matching (title + description + CWE + severity) surfaces duplicates before triagers waste time
- **Production security patterns** — Argon2id hashing, JWT refresh rotation, rate limiting, audit logging throughout
- **~7,000 lines of strictly typed backend code** — repository pattern, dependency injection, full async

---

## ⚙️ What It Does

| Feature | Detail |
|---|---|
| 🔐 **Role-Based Access Control** | Researcher, Company, Admin roles — JWT with refresh token rotation |
| 📋 **Full Triage Workflow** | NEW → TRIAGING → ACCEPTED / DUPLICATE / INFORMATIVE → RESOLVED → DISCLOSED |
| 🧮 **CVSS Scoring** | Full CVSS integration + CWE tagging on every vulnerability report |
| 🔍 **Duplicate Detection** | Fuzzy multi-signal scorer — Jaccard title similarity + trigram description overlap + CWE match |
| 💰 **Bounty & Reward Tiers** | Program-configurable reward tiers, payout tracking, researcher earnings dashboard |
| 🔒 **Session Security** | Multi-device session management, token versioning for instant invalidation |
| ⚡ **Rate Limiting** | Per-endpoint rate limiting with Redis-backed counters |
| 📎 **Attachments & Comments** | File attachments, internal/external comments, audit trail |

---

## 🏗️ Architecture

```mermaid
flowchart TD
    U1["👤 Researcher\nSubmit reports\nCheck duplicates\nTrack earnings"]
    U2["🏢 Company\nManage programs\nTriage reports\nAward bounties"]
    U3["🛡️ Admin\nPlatform oversight\nUser management"]

    FE["🖥️ React 19 Frontend\nTypeScript · Vite · TanStack Query\nZustand · React Router 7"]

    API["⚡ FastAPI Backend\nAsync · Repository pattern\nDependency injection\n~7,000 lines typed code"]

    AUTH["🔐 Auth Layer\nArgon2id hashing\nJWT + refresh rotation\nMulti-device sessions\nToken versioning"]

    REPORTS["📋 Reports Module\nFull triage workflow\nCVSS + CWE scoring\nAttachments + comments"]

    DUP["🔍 Duplicate Detector\nJaccard title similarity 40%\nTrigram description 35%\nCWE exact match 15%\nSeverity bonus 10%"]

    PROG["🎯 Programs Module\nScope management\nReward tiers\nSLA tracking"]

    PG["🗄️ PostgreSQL 18\nAlembic migrations\nAudit trail\nFull-text indexes"]

    REDIS["⚡ Redis 7\nSessions\nRate limiting\nToken blacklist"]

    U1 --> FE
    U2 --> FE
    U3 --> FE
    FE -->|HTTPS REST| API
    API --> AUTH
    API --> REPORTS
    API --> PROG
    REPORTS --> DUP
    API --> PG
    API --> REDIS

    classDef user fill:#1e293b,stroke:#8b5cf6,color:#e2e8f0
    classDef frontend fill:#1e293b,stroke:#3b82f6,color:#e2e8f0
    classDef backend fill:#1e293b,stroke:#10b981,color:#e2e8f0
    classDef storage fill:#1e293b,stroke:#f59e0b,color:#e2e8f0
    classDef feature fill:#1e293b,stroke:#06b6d4,color:#e2e8f0

    class U1,U2,U3 user
    class FE frontend
    class API,AUTH backend
    class PG,REDIS storage
    class REPORTS,DUP,PROG feature
```

---

## 🔍 Duplicate Detection Engine

The built-in duplicate detector (`GET /reports/{id}/check-duplicates`) uses a **zero-dependency multi-signal scoring** approach:

| Signal | Weight | Method |
|---|---|---|
| Title similarity | 40% | Jaccard on normalised token sets |
| Description overlap | 35% | Character-level trigram similarity |
| CWE match | 15% | Exact CWE identifier match |
| Severity match | 10% | Same severity class bonus |

Returns top-5 candidates ranked by composite score — no external ML library needed.

---

## 🚦 Quick Start

```bash
docker compose up -d
```

Visit **`http://localhost:8420`** once the containers are healthy.

> [!TIP]
> Uses [`just`](https://github.com/casey/just) as a command runner — type `just` to see all commands.
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

---

## 🛠️ Tech Stack

| Layer | Technologies |
|---|---|
| **Backend** | FastAPI, SQLAlchemy 2.0 (async), PostgreSQL 18, Redis 7, Alembic, Argon2id, JWT |
| **Frontend** | React 19, TypeScript 5.9, Vite 7, React Router 7.1, TanStack Query v5, Zustand |
| **Security** | Argon2id password hashing, refresh token rotation, rate limiting, audit logging |
| **Infra** | Docker Compose, multi-stage builds, health checks |

---

## 📡 Key API Endpoints

| Endpoint | Description |
|---|---|
| `POST /reports` | Submit a vulnerability report |
| `GET /reports/{id}` | Get report with full details |
| `GET /reports/{id}/check-duplicates` | Run duplicate detection |
| `PATCH /reports/{id}/triage` | Triage a report (program owner) |
| `GET /reports/inbox` | Company inbox across all programs |
| `GET /reports/stats` | Researcher earnings & stats |

---

## 📚 Learn Modules

| Module | Topic |
|---|---|
| [00 - Overview](learn/00-OVERVIEW.md) | Prerequisites and quick start |
| [01 - Concepts](learn/01-CONCEPTS.md) | Security theory and real-world breaches |
| [02 - Architecture](learn/02-ARCHITECTURE.md) | System design and data flow |
| [03 - Implementation](learn/03-IMPLEMENTATION.md) | Code walkthrough |
| [04 - Challenges](learn/04-CHALLENGES.md) | Extension ideas and exercises |

---

## 👨‍💻 Author

<div align="center">

<a href="https://github.com/iitking">
  <img src="https://github.com/iitking.png" width="110" height="110" style="border-radius:50%" alt="Nivesh Kumar Meena" />
</a>

### **Nivesh Kumar Meena**

**AI Architect · MLOps Engineer** | B.Tech Electrical Engineering, **IIT Roorkee**

*Building agentic AI systems, RAG pipelines and production-ready ML.*

<a href="https://www.linkedin.com/in/nivesh-kumar-meena-a31465221/"><img src="https://img.shields.io/badge/LinkedIn-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white" alt="LinkedIn" /></a>
<a href="https://github.com/iitking"><img src="https://img.shields.io/badge/GitHub-181717?style=for-the-badge&logo=github&logoColor=white" alt="GitHub" /></a>
<a href="mailto:niveshkr149@gmail.com"><img src="https://img.shields.io/badge/Email-D14836?style=for-the-badge&logo=gmail&logoColor=white" alt="Email" /></a>

<br/><br/>

⭐ **If you found this project useful, please give it a star!** ⭐

<sub>Open to AI/ML engineering opportunities and collaborations.</sub>

</div>

---

<div align="center">
  <sub>Made with ❤️ by <a href="https://github.com/iitking">Nivesh Kumar Meena</a> · © 2026 · AGPL-3.0 License</sub>
</div>

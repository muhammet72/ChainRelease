# ChainRelease

> **Secure Every Contract. Verify Every Release.**

[![Status](<https://img.shields.io/badge/status-active%20development%20(pre--production)-orange>)](#development-status)
[![Node.js](https://img.shields.io/badge/node-%3E%3D20.0.0-339933?logo=node.js&logoColor=white)](#prerequisites)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.6-3178C6?logo=typescript&logoColor=white)](#technology-stack)
[![Solidity](https://img.shields.io/badge/Solidity-0.8.24-363636?logo=solidity&logoColor=white)](#smart-contract-development)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](#license)

**An EVM-focused Smart Contract Lifecycle Security & Release Governance Platform.**

ChainRelease is an open-source, B2B developer infrastructure platform designed to help blockchain engineering and security teams manage, analyze, verify, approve, attest, and monitor EVM smart contracts across their entire lifecycle.

> **Development Status Notice:** ChainRelease is currently under active development. Its architecture and planned capabilities describe the intended product direction and should not be interpreted as confirmation that every module is production-ready.

---

## Table of Contents

- [Overview](#overview)
- [Why ChainRelease?](#why-chainrelease)
- [Problem Statement](#problem-statement)
- [Core Capabilities](#core-capabilities)
- [Platform Architecture](#platform-architecture)
- [System Architecture Diagram](#system-architecture-diagram)
- [Technology Stack](#technology-stack)
- [Core Modules](#core-modules)
- [End-to-End Workflow](#end-to-end-workflow)
- [Supported EVM Networks](#supported-evm-networks)
- [Project Structure](#project-structure)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Local Development Setup](#local-development-setup)
- [Environment Configuration](#environment-configuration)
- [Database Setup and Migrations](#database-setup-and-migrations)
- [Running the Applications](#running-the-applications)
- [Running Background Workers](#running-background-workers)
- [Smart Contract Development](#smart-contract-development)
- [Testing](#testing)
- [API and SDK](#api-and-sdk)
- [Security Considerations](#security-considerations)
- [Development Status](#development-status)
- [Roadmap](#roadmap)
- [Target Customers](#target-customers)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [License](#license)
- [Contact](#contact)

---

## Overview

Smart contract development does not end at compilation or a one-time audit. Engineering teams operating DeFi protocols, token contracts, proxy architectures, and treasury systems must continuously answer three critical questions:

1. **Is my smart contract secure?** — What verified and heuristic risks exist in the Solidity codebase prior to release?
2. **Is this the approved release?** — Does the bytecode deployed on-chain match the reviewed source code, compiler settings, storage layout, and approved release manifest?
3. **Is my deployed contract behaving as expected?** — Have unauthorized proxy upgrades, ownership transfers, or privileged role changes occurred after deployment?

ChainRelease is not intended to be merely a Solidity vulnerability scanner. Its objective is to unify **Smart Contract Security**, **Release Governance**, and **Verifiable On-Chain Release History** inside a single, auditable engineering platform.

---

## Why ChainRelease?

Most Web3 engineering teams assemble their smart contract delivery pipeline from disconnected tools: one tool for static analysis, another for compilation, manual checklists for release approval, Git repositories for version history, and separate platforms for post-deployment monitoring.

ChainRelease's intended product differentiation is the integration of three capabilities into one cohesive workflow:

- **Smart Contract Security Analysis** with explicit separation between evidence-backed `verified` findings and `heuristic` warnings.
- **Release Governance** enforcing bytecode diffs, slot-by-slot storage layout compatibility checks, privileged role diffs, canonical manifest hashing, and separation-of-duties approval gates.
- **Verifiable On-Chain Release History** backed by a non-custodial Solidity attestation contract (`ReleaseRegistry.sol`).

_Note: This positioning represents ChainRelease's intended product differentiation rather than a claim of market uniqueness. Teams may use ChainRelease alongside specialized ecosystem tools such as OpenZeppelin, Tenderly, Certora, Forta, or Sourcify._

---

## Problem Statement

A typical EVM protocol contains token, staking, lending, vault, proxy/upgradeable, and governance contracts that evolve continuously. In fragmented workflows:

- **Inventory sprawl:** Contract addresses, ABIs, compiler settings, and network mappings are scattered across repositories, scripts, and team notes.
- **Inconsistent security gates:** Static analysis is run ad hoc, and false positives without confidence separation slow down developers.
- **Deployment drift:** Subtle differences in compiler version, optimizer settings, constructor arguments, or metadata can cause deployed bytecode to diverge from reviewed source code.
- **Uncontrolled upgrades:** Storage slot collisions or unintended privileged role changes can be introduced without structured review or separation of duties.
- **Delayed incident detection:** Post-deployment events such as `Upgraded`, `OwnershipTransferred`, `RoleGranted`, or `RoleRevoked` are often noticed too late.

ChainRelease addresses this fragmentation by linking source compilation, security analysis, release approval, on-chain attestation, and post-deployment event monitoring into one auditable system.

---

## Core Capabilities

| Capability                           | Summary                                                                                                                                                                               | Status                                                                           |
| :----------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | :------------------------------------------------------------------------------- |
| **Smart Contract Registry**          | Centralized inventory per organization and project with Solidity source, ABI, bytecode hashes, compiler settings, and proxy metadata.                                                 | Implemented                                                                      |
| **Security Analysis Engine**         | `solc` AST-based verified rules, compiler warnings, heuristic risk detectors, and Slither JSON parser integration.                                                                    | Partially Implemented _(host Slither CLI unverified)_                            |
| **Bytecode & Proxy Verification**    | `solc` compilation, CBOR metadata stripping, runtime bytecode hashing/comparison, and EIP-1967/UUPS/Beacon proxy inspection via `viem`.                                               | Partially Implemented _(live testnet RPC unverified)_                            |
| **Release Governance**               | Version-to-version bytecode diff, slot-by-slot storage layout collision analysis, privileged role diff, canonical `manifestHash`, and multi-reviewer approvals without self-approval. | Implemented                                                                      |
| **On-Chain Release Attestation**     | Non-custodial `ReleaseRegistry.sol` storing canonical release manifest hashes, bytecode/storage hashes, and revocation state.                                                         | Partially Implemented _(Hardhat local tested; Sepolia unverified)_               |
| **Blockchain Monitoring & Alerting** | `eth_getLogs` watcher for `Upgraded`, `OwnershipTransferred`, `RoleGranted`, and `RoleRevoked`, rule filtering, and HMAC-signed webhook/Slack notifications.                          | Partially Implemented _(local JSON-RPC tested; live testnet & Redis unverified)_ |
| **Developer API, SDK & CI/CD**       | Versioned NestJS REST API (`/api/v1`), typed TypeScript SDK (`@chainrelease/sdk`), scoped `cr_live_*` API keys, and GitHub Actions workflow templates.                                | Partially Implemented _(Foundry, GitLab CI, Jenkins planned)_                    |
| **Enterprise Multi-Tenancy & RBAC**  | Organization isolation, role-based access control, scoped API keys, JWT refresh rotation, and immutable audit logs.                                                                   | Implemented _(live PostgreSQL & HttpOnly cookie hardening pending)_              |

---

## Platform Architecture

ChainRelease is organized as an **npm workspaces TypeScript monorepo** consisting of:

- **Frontend (`apps/web`)**: Next.js 14 App Router web application providing management interfaces for projects, contracts, security scans, releases, monitoring, notifications, integrations, API keys, and organization settings.
- **Backend API (`apps/api`)**: NestJS 10 REST API (`/api/v1`) using Drizzle ORM with dual-driver support (`pg` for PostgreSQL 16 and `@electric-sql/pglite` for zero-config local development/testing), Helmet security headers, CORS, rate limiting, and Zod validation.
- **Background Worker (`apps/worker`)**: Standalone BullMQ + Redis worker process handling three queues: `security-scans`, `blockchain-monitoring`, and `notifications`. When `USE_EXTERNAL_WORKER=false`, the API falls back to an asynchronous in-process queue for local development.
- **Shared & Domain Packages (`packages/*`)**:
  - `@chainrelease/config`: Zod-validated environment configuration.
  - `@chainrelease/shared`: Shared TypeScript domain types, enums, API response envelopes, and Zod request schemas.
  - `@chainrelease/blockchain`: `solc` compiler wrapper, CBOR metadata stripper, `solc` AST & heuristic security analyzer, Slither output parser, EIP-1967 proxy detector, release/storage/role differ, SSRF-hardened RPC fetch wrapper, `eth_getLogs` event monitor, HMAC webhook delivery, and `viem` `ReleaseRegistry` client.
  - `@chainrelease/sdk`: Typed TypeScript HTTP client for CI/CD and programmatic integration.
- **Smart Contracts (`contracts/`)**: Hardhat workspace containing `ReleaseRegistry.sol` (OpenZeppelin `AccessControl` + `Pausable`, non-custodial) and automated tests.

---

## System Architecture Diagram

The diagram below illustrates the intended full-stack system architecture. Components marked _(live infra unverified)_ exist in the repository and pass local/unit checks, but have not yet been verified against live PostgreSQL 16, Redis 7, Docker daemon, or public EVM testnets.

```mermaid
flowchart TB
    subgraph Client["Client & Developer Layer"]
        Web["Next.js 14 Web App<br/>(apps/web)"]
        SDK["TypeScript SDK & CI/CD<br/>(packages/sdk, GitHub Actions)"]
    end

    subgraph ControlPlane["API Control Plane"]
        API["NestJS REST API (/api/v1)<br/>Auth · RBAC · Audit Logs · Governance<br/>(apps/api)"]
    end

    subgraph DataLayer["Persistence & Queueing"]
        PG["PostgreSQL 16 (pg)<br/>or Local PGlite WASM<br/>(18 Drizzle Tables)"]
        Redis["Redis 7 & BullMQ<br/>Queues: security-scans,<br/>blockchain-monitoring, notifications<br/>(live Redis unverified)"]
    end

    subgraph Workers["Async Execution Engine"]
        Worker["External Worker (apps/worker)<br/>or In-Process Fallback"]
        Engine["Blockchain & Security Engine<br/>solc 0.8.24 · AST · Slither · Bytecode Diff<br/>Storage Layout Diff · eth_getLogs<br/>(packages/blockchain)"]
    end

    subgraph External["External Systems & EVM Networks"]
        EVM["EVM JSON-RPC Networks<br/>Hardhat Local (tested) · Sepolia / Mainnets (unverified)"]
        Registry["ReleaseRegistry.sol<br/>On-Chain Manifest Attestation<br/>(contracts/)"]
        Notify["Webhooks & Slack<br/>(HMAC-SHA256 Signed Delivery)"]
    end

    Web --> API
    SDK --> API
    API --> PG
    API --> Redis
    Redis --> Worker
    Worker --> PG
    Worker --> Engine
    API --> Engine
    Engine --> EVM
    Engine --> Registry
    Worker --> Notify
```

---

## Technology Stack

### Verified in Repository

Every technology listed below has been directly verified in the repository's `package.json`, configuration files, and source code:

| Layer                     | Verified Technologies & Versions                                                                                                                                             | Location                                                                   |
| :------------------------ | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------- |
| **Monorepo & Tooling**    | npm workspaces, Node.js `>=20.0.0`, TypeScript `^5.6.3`, `tsx ^4.19.2`                                                                                                       | `package.json`, `tsconfig.base.json`                                       |
| **Frontend**              | Next.js `14.2.18` (App Router), React `18.3.1`, Tailwind CSS `^3.4.14`, TanStack Query `^5.61.3`, React Hook Form `^7.53.2`, Zod `^3.23.8`, Recharts `^2.13.3`, Lucide React | `apps/web/package.json`                                                    |
| **Backend API**           | NestJS `^10.4.7`, Express `^4.21.1`, Helmet `^8.0.0`, `express-rate-limit ^7.4.1`, `bcryptjs ^2.4.3`, `jsonwebtoken ^9.0.2`, Zod `^3.23.8`                                   | `apps/api/package.json`                                                    |
| **Database & ORM**        | Drizzle ORM `^0.36.4`, Drizzle Kit `^0.28.1`, `pg ^8.13.1` (PostgreSQL 16 target), `@electric-sql/pglite ^0.2.15` (local WASM driver)                                        | `apps/api/src/db/`                                                         |
| **Queue & Workers**       | BullMQ `^5.28.2`, IORedis `^5.4.1`, in-process async fallback                                                                                                                | `apps/api/src/queue/`, `apps/worker/`                                      |
| **Smart Contracts**       | Solidity `0.8.24`, Hardhat `^2.22.15`, `@nomicfoundation/hardhat-toolbox ^5.0.0`, `@openzeppelin/contracts ^5.1.0`                                                           | `contracts/`                                                               |
| **Blockchain & Security** | `solc 0.8.24` (AST & compilation), `viem ^2.21.53`, Slither JSON parser (external binary optional)                                                                           | `packages/blockchain/`                                                     |
| **SDK**                   | TypeScript (`@chainrelease/sdk`, native `fetch`)                                                                                                                             | `packages/sdk/`                                                            |
| **Testing**               | Vitest `^2.1.5`, Hardhat Test (Mocha/Chai), Supertest `^7.0.0`, React Testing Library `^16.0.1`, Playwright `^1.49.0`                                                        | Root & workspace `package.json`                                            |
| **Containerization & CI** | Dockerfiles (`node:20-alpine`, worker installs Python + `slither-analyzer` + `solc-select`), Docker Compose (`postgres:16-alpine`, `redis:7-alpine`), GitHub Actions         | `infrastructure/docker/`, `docker-compose.yml`, `.github/workflows/ci.yml` |

### Planned / Not Yet Implemented

- **Foundry (`forge`)** integration
- **GitLab CI** and **Jenkins** native pipeline templates
- **Email** notification delivery channel
- **HttpOnly cookie + CSRF** session storage migration for the web frontend (currently uses browser `localStorage`)
- **Redis-backed distributed rate limiting** (currently uses in-memory `express-rate-limit`)

---

## Core Modules

### Module 1 — Smart Contract Registry

- **Status:** `Implemented`
- **Purpose:** Maintains a centralized, multi-tenant inventory of smart contracts organized by organization, project, and EVM chain.
- **Capabilities in Code:** Stores contract name, address, chain ID, deterministic `onchainContractId`, Solidity source code, multi-file `additionalSources`, compiler version and settings, ABI, creation/runtime bytecode hashes, storage layout, proxy metadata (`isProxy`, `proxyType`, `implementationAddress`, `adminAddress`), verification status, and version history (`contracts` and `contract_versions` tables).

### Module 2 — Smart Contract Security Analyzer

- **Status:** `Partially Implemented` _(AST & heuristic engine implemented; live host Slither CLI execution unverified)_
- **Purpose:** Performs automated static security analysis on Solidity source code during registration and release preparation.
- **Security Checks:**

| Check Category                                                                   | Target Risk                                                                   | Classification in Code                                   |
| :------------------------------------------------------------------------------- | :---------------------------------------------------------------------------- | :------------------------------------------------------- |
| Reentrancy                                                                       | External calls before state updates (including internal cross-function paths) | Verified (`solc` AST)                                    |
| Selfdestruct                                                                     | `selfdestruct` / `suicide` usage                                              | Verified (`solc` AST)                                    |
| Unprotected Initializer                                                          | `initialize` / `init` functions lacking initializer guards                    | Verified (`solc` AST)                                    |
| Delegatecall                                                                     | Dangerous `delegatecall` invocations                                          | Verified (`solc` AST)                                    |
| Compiler Diagnostics                                                             | Solidity compiler warnings (`SOLC-WARN`)                                      | Verified (`solc`)                                        |
| Access Control, `tx.origin`, Unchecked Calls, Integer/Arithmetic, Upgradeability | Pattern-based risk indicators requiring human review                          | Heuristic + Slither parser (when `slither` is installed) |

- **Findings Classification:** Every scan explicitly separates **`verified`** findings (backed by `solc` AST or compiler evidence) from **`heuristic`** findings (potential risks requiring expert review) and attaches a mandatory disclaimer stating that automated analysis cannot prove the absence of vulnerabilities.

### Module 3 — Bytecode Verification

- **Status:** `Partially Implemented` _(compilation, CBOR stripping, bytecode hashing, and proxy slot inspection implemented; live testnet RPC verification unverified)_
- **Purpose:** Verifies that bytecode deployed on-chain matches the expected compiled Solidity source code.
- **Why Bytecode Verification Is Non-Trivial:** Simple string comparison of compiled output against `eth_getCode` fails in practice because Solidity appends CBOR-encoded compiler metadata hashes, constructor arguments affect creation bytecode, optimizer runs and compiler versions alter opcodes, library addresses may be linked at deployment, and proxy contracts delegate execution to separate implementation contracts.
- **Technical Approach:** `@chainrelease/blockchain` compiles Solidity source via `solc 0.8.24` (with `@openzeppelin/contracts/*` import resolution and compiler version validation), strips CBOR metadata before hashing runtime bytecode, compares against RPC-fetched bytecode via `viem`, and inspects EIP-1967 implementation, admin, and beacon storage slots (`proxy-detector.ts`).

### Module 4 — Release Governance

- **Status:** `Implemented`
- **Purpose:** Enforces structured, auditable smart contract versioning and approval gates prior to deployment or upgrade.
- **Capabilities in Code:**
  - Creates versioned releases (`draft`, `pending_approval`, `approved`, `rejected`, `registered_onchain`).
  - Computes runtime bytecode diffs, slot-by-slot Solidity storage layout collision analysis (`safe_expected`, `review_required`, `potentially_dangerous`), and privileged function/role diffs (`release-differ.ts`).
  - Generates a canonical, lexicographically serialized `manifestHash` over release metadata.
  - **Separation of Duties:** Enforces transactional `FOR UPDATE` locking during approval, blocks self-approval (`createdBy === reviewerId`), blocks approving `draft` releases directly, validates reviewer organization role, synchronizes `releases.manifest.approvals`, and records every action in `audit_logs`.

### Module 5 — Blockchain Monitoring & Alerting

- **Status:** `Partially Implemented` _(`eth_getLogs` watcher, rule filtering, reorg lookback, and HMAC webhook/Slack delivery implemented and tested against local JSON-RPC; live testnet RPC & live Redis scheduler unverified)_
- **Purpose:** Continuously tracks critical post-deployment contract events and alerts engineering/security teams.
- **Monitored Events:**

| Event                  | Significance                        |
| :--------------------- | :---------------------------------- |
| `Upgraded`             | Proxy implementation address change |
| `OwnershipTransferred` | Contract ownership transfer         |
| `RoleGranted`          | Privileged role assignment          |
| `RoleRevoked`          | Privileged role revocation          |

- **Technical Approach:** Uses `viem` and `eth_getLogs` with ABI event decoding (`event-monitor.ts`), per-contract `lastCheckedBlock` tracking with reorg lookback, `monitoring_rules` filtering, BullMQ recurring jobs, and SSRF-protected, HMAC-SHA256-signed outbound webhook and Slack delivery (`webhook-delivery.ts`).
- **Scope Boundary:** ChainRelease is a **detection, monitoring, and alerting platform**—it is **not** an inline transaction-blocking firewall and does not automatically pause or intercept on-chain transactions.

### Module 6 — On-Chain Release Registry (`ReleaseRegistry.sol`)

- **Status:** `Partially Implemented` _(Solidity contract implemented and passing Hardhat unit tests; live Sepolia deployment and block explorer verification unverified)_
- **Purpose:** Provides a tamper-evident on-chain record of approved smart contract releases.
- **Capabilities in Code:**
  - Inherits OpenZeppelin `AccessControl` (`DEFAULT_ADMIN_ROLE`, `REGISTRAR_ROLE`) and `Pausable`.
  - Explicitly rejects all native ETH transfers (`receive()` / `fallback()` revert with `FundsNotAccepted`) — strictly non-custodial.
  - Supports project registration, authorized project signers, atomic project ownership transfer (`transferProjectOwnership`), release registration, on-chain release verification, release revocation with reason, and paginated contract version history (`getContractVersionHistoryPaginated`).
  - **Privacy & Gas Minimization:** Full Solidity source code and confidential metadata are **never** stored on-chain. Only cryptographic hashes (`projectId`, `contractId`, `manifestHash`, `bytecodeHash`, `storageLayoutHash`), public contract/implementation addresses, chain ID, version string, and timestamps are written to the chain.
  - _Note: No production or testnet deployment address is claimed in this document until a verified deployment is completed._

### Module 7 — Developer API, SDK & CI/CD Integration

- **Status:** `Partially Implemented` _(REST API, TypeScript SDK, scoped API keys, HMAC webhooks, and GitHub Actions workflow templates implemented; Hardhat plugin, Foundry, GitLab CI, and Jenkins integrations planned)_
- **Purpose:** Embeds ChainRelease security checks, contract registration, release creation, and verification directly into developer workflows and CI/CD pipelines.

### Module 8 — Enterprise Organization, RBAC & Audit Logs

- **Status:** `Implemented` _(core multi-tenant RBAC, API key scope enforcement, inactive user checks, and audit logging implemented and verified via PGlite E2E tests; live PostgreSQL verification and specialized Security Engineer/Auditor role expansion pending)_
- **Purpose:** Enables multi-team governance with tenant isolation and full operational traceability.
- **Roles:**
  - **Implemented in `packages/shared` (`ORG_ROLES`):** `owner`, `admin`, `reviewer`, `developer`, `viewer`.
  - **Target Enterprise Role Taxonomy (Roadmap Alignment):** Organization Admin (`owner`/`admin`), Developer (`developer`), Security Engineer _(planned specialization)_, Reviewer (`reviewer`), and Auditor (`viewer` / _(planned read-only audit specialization)_).
- **API Key Scopes (`API_KEY_SCOPES`):** `read`, `write`, `scan`, `release`, `monitor` (enforced fail-closed via `OrgGuard` and `@RequireApiKeyScopes`).

---

## End-to-End Workflow

```mermaid
flowchart LR
    Dev["1. Developer<br/>Register Contract & Source"] --> Scan["2. Security Analysis<br/>solc AST · Heuristic · Slither"]
    Scan --> Verify["3. Bytecode Verification<br/>Compile · Strip CBOR · RPC Match"]
    Verify --> Release["4. Release Review<br/>Bytecode, Storage & Role Diff"]
    Release --> Approve["5. Approval Gate<br/>Separation of Duties"]
    Approve --> Attest["6. On-Chain Attestation<br/>ReleaseRegistry.sol"]
    Attest --> Monitor["7. Continuous Monitoring<br/>eth_getLogs · Alerts · Audit Log"]
```

### 15-Stage Lifecycle Breakdown

| Stage                                  | Description                                                                                 | Current Implementation Status                                                  |
| :------------------------------------- | :------------------------------------------------------------------------------------------ | :----------------------------------------------------------------------------- |
| 1. Organization registration           | Create tenant organization and initial owner account                                        | Implemented                                                                    |
| 2. Team creation & role assignment     | Invite/manage members with RBAC roles (`owner`, `admin`, `reviewer`, `developer`, `viewer`) | Implemented                                                                    |
| 3. Blockchain project registration     | Register project with default chain and deterministic `onchainProjectId`                    | Implemented                                                                    |
| 4. Smart contract registration         | Register contract address, network, and metadata                                            | Implemented                                                                    |
| 5. Solidity source submission          | Submit single or multi-file Solidity source with compiler settings                          | Implemented                                                                    |
| 6. Security analysis                   | Run `solc` AST verified checks, heuristic detectors, and optional Slither parser            | Partially Implemented _(Slither CLI unverified)_                               |
| 7. Bytecode verification               | Compile source, normalize CBOR metadata, and compare against RPC bytecode & proxy slots     | Partially Implemented _(live RPC unverified)_                                  |
| 8. Release creation                    | Create candidate release linked to a contract version                                       | Implemented                                                                    |
| 9. Version & storage layout comparison | Diff runtime bytecode, storage slots, and privileged roles against previous release         | Implemented                                                                    |
| 10. Release review & approval          | Enforce non-self, non-draft reviewer approval gates                                         | Implemented                                                                    |
| 11. Release manifest generation        | Compute canonical `manifestHash` and synchronize approval records                           | Implemented                                                                    |
| 12. On-chain attestation               | Submit manifest hash to `ReleaseRegistry.sol`                                               | Partially Implemented _(Hardhat local tested; Sepolia unverified)_             |
| 13. Deployment verification            | Verify on-chain attestation record against database manifest                                | Partially Implemented _(live testnet unverified)_                              |
| 14. Continuous blockchain monitoring   | Poll `eth_getLogs` for upgrades, ownership transfers, and role changes                      | Partially Implemented _(local JSON-RPC tested; live testnet/Redis unverified)_ |
| 15. Security alerts & audit history    | Dispatch HMAC-signed webhook/Slack notifications and record audit trail                     | Implemented _(live Redis worker queue unverified)_                             |

---

## Supported EVM Networks

ChainRelease targets EVM-compatible networks. The table below distinguishes between chains seeded in `apps/api/src/db/index.ts`, broader target networks, and verified runtime connectivity:

| Network               | Chain ID   | Seeded in DB        | Hardhat Config | Live Integration Status                      |
| :-------------------- | :--------- | :------------------ | :------------- | :------------------------------------------- |
| **Hardhat Localhost** | `31337`    | Yes                 | Yes            | Implemented & Locally Tested                 |
| **Ethereum Sepolia**  | `11155111` | Yes                 | Yes            | Configured; Live Deployment & RPC Unverified |
| **Ethereum Mainnet**  | `1`        | Yes                 | No             | Compatibility Target; Unverified             |
| **Arbitrum One**      | `42161`    | Yes                 | No             | Compatibility Target; Unverified             |
| **Base Mainnet**      | `8453`     | Yes                 | No             | Compatibility Target; Unverified             |
| **Optimism**          | `10`       | No _(configurable)_ | No             | Planned Target                               |
| **Polygon**           | `137`      | No _(configurable)_ | No             | Planned Target                               |

---

## Project Structure

```text
chainrelease/
├── apps/
│   ├── api/                        # NestJS 10 REST API (/api/v1), Drizzle ORM (18 tables), migrations, E2E tests
│   ├── worker/                     # BullMQ external worker (security-scans, blockchain-monitoring, notifications)
│   └── web/                        # Next.js 14 App Router UI (12 pages) & Playwright E2E specs
├── packages/
│   ├── config/                     # Zod-validated environment configuration loader
│   ├── shared/                     # Domain types, RBAC roles, API key scopes, Zod DTO schemas
│   ├── blockchain/                 # solc compiler, AST/heuristic analyzer, proxy detector, differ, event monitor, RPC security
│   └── sdk/                        # Typed TypeScript ChainReleaseClient
├── contracts/                      # Hardhat workspace, ReleaseRegistry.sol, deployment script, unit tests
├── infrastructure/
│   └── docker/                     # Multi-stage Dockerfiles (Dockerfile.api, Dockerfile.worker, Dockerfile.web)
├── docs/
│   ├── architecture/               # System architecture, database schema, API contracts
│   ├── development/                # Local setup, testing strategy, deployment guide, agent workflow
│   ├── engineering/                # Audit reports, ADRs, project memory, release readiness reports
│   └── security/                   # Threat model & smart contract security documentation
├── .github/workflows/ci.yml        # GitHub Actions build, typecheck & test workflow
├── docker-compose.yml              # PostgreSQL 16, Redis 7, API, Worker, and Web stack
├── .env.example                    # Safe environment variable reference
└── package.json                    # Root npm workspaces & scripts
```

---

## Prerequisites

- **Node.js** `>= 20.0.0` and **npm** (required)
- **PostgreSQL 16** (optional for local development — PGlite WASM is used by default via `DATABASE_URL=pglite://.data/pglite`)
- **Redis 7** (optional for local development — required when running `apps/worker` with `USE_EXTERNAL_WORKER=true`)
- **Docker & Docker Compose** (optional, for containerized full-stack execution)
- **Slither (`slither`)** (optional, for external static analysis alongside the built-in `solc` AST analyzer)

---

## Installation

```bash
# 1. Clone the repository
git clone <repository-url>
cd chainrelease

# 2. Install workspace dependencies
npm install

# 3. Copy the environment configuration template
cp .env.example .env

# 4. Build all workspace packages and applications
npm run build
```

---

## Local Development Setup

For zero-infrastructure local development, `.env.example` defaults to:

- `DATABASE_URL=pglite://.data/pglite` (embedded PostgreSQL WASM storage)
- `USE_EXTERNAL_WORKER=false` (in-process asynchronous job execution)

```bash
# Run database migrations and seed default EVM chains
npm run db:migrate
```

For full-stack containerized setup (PostgreSQL 16, Redis 7, API, Worker, Web):

```bash
docker compose up --build
```

_Note: `docker compose config` has been validated, but live container build and startup via a running Docker daemon have not yet been verified in the project's CI/test environment._

---

## Environment Configuration

All environment variables are validated via Zod in [`packages/config/src/index.ts`](packages/config/src/index.ts). Reference values are provided in [`.env.example`](.env.example).

| Variable                      | Required     | Default / Example Value              | Purpose                                                                                     |
| :---------------------------- | :----------- | :----------------------------------- | :------------------------------------------------------------------------------------------ |
| `NODE_ENV`                    | No           | `development`                        | Runtime environment (`development`, `test`, `production`)                                   |
| `LOG_LEVEL`                   | No           | `info`                               | Logging verbosity (`debug`, `info`, `warn`, `error`)                                        |
| `API_PORT`                    | No           | `4000`                               | Port for the NestJS API server                                                              |
| `API_HOST`                    | No           | `0.0.0.0`                            | Bind host for the NestJS API server                                                         |
| `CORS_ORIGIN`                 | No           | `http://localhost:3000`              | Comma-separated allowed CORS origins                                                        |
| `NEXT_PUBLIC_API_URL`         | Yes _(web)_  | `http://localhost:4000/api/v1`       | Base API URL consumed by the Next.js frontend                                               |
| `DATABASE_URL`                | Yes          | `pglite://.data/pglite`              | PostgreSQL connection URI (`postgresql://...`) or local `pglite://` / `memory://`           |
| `REDIS_URL`                   | Conditional  | `redis://localhost:6379`             | Redis connection URI (required when `USE_EXTERNAL_WORKER=true`)                             |
| `USE_EXTERNAL_WORKER`         | No           | `false`                              | Set to `true` to dispatch BullMQ jobs to `apps/worker` via Redis                            |
| `JWT_ACCESS_SECRET`           | Yes _(prod)_ | _(change in production, >=32 chars)_ | Secret for signing JWT access tokens                                                        |
| `JWT_REFRESH_SECRET`          | Yes _(prod)_ | _(change in production, >=32 chars)_ | Secret for signing JWT refresh tokens                                                       |
| `JWT_ACCESS_TTL`              | No           | `15m`                                | Access token lifetime                                                                       |
| `JWT_REFRESH_TTL`             | No           | `7d`                                 | Refresh token lifetime                                                                      |
| `DEFAULT_CHAIN_ID`            | No           | `31337`                              | Default EVM chain ID for new projects                                                       |
| `DEFAULT_RPC_URL`             | No           | `http://127.0.0.1:8545`              | Default local EVM JSON-RPC endpoint                                                         |
| `SEPOLIA_RPC_URL`             | No           | `https://rpc.sepolia.org`            | Ethereum Sepolia RPC endpoint                                                               |
| `ARBITRUM_RPC_URL`            | No           | `https://arb1.arbitrum.io/rpc`       | Arbitrum One RPC endpoint                                                                   |
| `BASE_RPC_URL`                | No           | `https://mainnet.base.org`           | Base Mainnet RPC endpoint                                                                   |
| `RELEASE_REGISTRY_ADDRESS`    | Optional     | _(empty)_                            | Deployed `ReleaseRegistry.sol` contract address                                             |
| `REGISTRY_SIGNER_PRIVATE_KEY` | Optional     | _(empty — never commit)_             | Signer key for local Hardhat or testnet registry writes only                                |
| `ETHERSCAN_API_KEY`           | Optional     | _(empty)_                            | Etherscan API key for Hardhat contract verification                                         |
| `SLITHER_BIN`                 | No           | `slither`                            | Path or binary name for optional Slither static analysis                                    |
| `PLATFORM_ADMIN_EMAILS`       | Optional     | _(empty)_                            | Comma-separated admin emails authorized for global chain management (`POST /api/v1/chains`) |
| `ALLOW_LOCALHOST_RPC`         | No           | `true`                               | Allows localhost RPC URLs during local development (restrict in production)                 |

**Security Warning:** Never commit `.env` files, production `JWT_*` secrets, RPC API keys, or private keys to version control.

---

## Database Setup and Migrations

ChainRelease defines 18 relational tables in [`apps/api/src/db/schema.ts`](apps/api/src/db/schema.ts) and generates SQL migrations via Drizzle Kit (`apps/api/drizzle/0000_init_schema.sql`).

```bash
# Apply Drizzle migrations and seed default EVM chains
npm run db:migrate
```

- **Local Mode (`pglite://` or `memory://`):** Uses `@electric-sql/pglite` (verified in automated API tests).
- **PostgreSQL 16 Mode (`postgresql://...`):** Uses `node-postgres` (`pg`). _Note: Live PostgreSQL 16 execution has not yet been verified in the current test environment._

---

## Running the Applications

Start the API and Web applications in separate terminals:

```bash
# Terminal 1 — NestJS API (http://localhost:4000/api/v1)
npm run dev:api

# Terminal 2 — Next.js Web UI (http://localhost:3000)
npm run dev:web
```

API health endpoint: `GET http://localhost:4000/api/v1/health`

---

## Running Background Workers

To run the standalone BullMQ worker (`apps/worker`), ensure PostgreSQL and Redis are running and set `USE_EXTERNAL_WORKER=true` in `.env`:

```bash
# Terminal 3 — BullMQ Worker (queues: security-scans, blockchain-monitoring, notifications)
npm run dev:worker
```

When `USE_EXTERNAL_WORKER=false`, the API processes scan and notification tasks asynchronously in-process without requiring Redis.

---

## Smart Contract Development

The `contracts/` workspace uses Hardhat `2.22.15` and Solidity `0.8.24` (`optimizer: enabled, runs: 200`).

```bash
# Compile ReleaseRegistry.sol and mocks
npm run build --workspace=@chainrelease/contracts

# Run Hardhat unit tests
npm run test:contracts

# Start a local Hardhat EVM node (http://127.0.0.1:8545, chainId 31337)
npm run chain:node

# Deploy ReleaseRegistry.sol to the local Hardhat node (in a separate terminal)
npm run chain:deploy:local
```

---

## Testing

All root-level test and verification scripts are defined in [`package.json`](package.json):

```bash
# Typecheck all 7 workspaces
npm run typecheck

# Run full automated workspace test suite (contracts + blockchain + api + web)
npm test

# Run individual workspace suites
npm run test:contracts
npm run test:blockchain
npm run test:api
npm run test:web
npm test --workspace=@chainrelease/sdk
npm test --workspace=@chainrelease/worker

# Run Playwright browser E2E tests (requires Playwright Chromium browser binaries)
npm run test:e2e
```

_Note: Automated tests for `apps/api` run against in-memory PGlite (`memory://`) and trigger `pretest` compilation automatically. Live PostgreSQL 16, live Redis 7, Slither CLI, Sepolia testnet, and Playwright Chromium browser execution remain unverified._

---

## API and SDK

### REST API

The NestJS backend exposes a versioned JSON REST API under `/api/v1` with standardized response envelopes (`ApiSuccessEnvelope<T>` / `ApiErrorEnvelope`). Authentication supports:

- **JWT Bearer tokens** (`Authorization: Bearer <token>`) with refresh token rotation.
- **Scoped Organization API Keys** (`X-API-Key: cr_live_...`) stored as SHA-256 hashes.

See [`docs/architecture/api-contracts.md`](docs/architecture/api-contracts.md) for endpoint details.

### TypeScript SDK (`@chainrelease/sdk`)

The example below uses the **actual implemented methods** in [`packages/sdk/src/index.ts`](packages/sdk/src/index.ts):

```typescript
import { ChainReleaseClient } from "@chainrelease/sdk";

const client = new ChainReleaseClient({
  baseUrl: "http://localhost:4000/api/v1",
  apiKey: process.env.CHAINRELEASE_API_KEY,
});

// 1. Register a smart contract version
const contract = await client.registerContract(orgId, {
  projectId,
  chainId: 31337,
  name: "Vault",
  address: "0x0000000000000000000000000000000000000001",
  version: "1.0.0",
  sourceCode,
});

// 2. Trigger an asynchronous security scan and retrieve results
const scan = await client.triggerSecurityScan(
  orgId,
  contractId,
  contractVersionId,
);
const report = await client.getScan(orgId, scanId);

// 3. Create a release candidate and verify on-chain attestation
const release = await client.createRelease(orgId, {
  contractId,
  contractVersionId,
  version: "1.0.0",
  requiredApprovals: 1,
});

const verification = await client.verifyOnchain(orgId, releaseId);
```

---

## Security Considerations

- **Automated Analysis Limitations:** Automated static analysis (`solc` AST, heuristic rules, and optional Slither) **does not replace a professional third-party smart contract security audit**. Zero findings never guarantees the absence of logic bugs, economic exploits, or unknown vulnerabilities.
- **Authentication & RBAC:** API key requests are restricted to their bound organization, enforce fail-closed `@RequireApiKeyScopes`, verify active user status (`isActive`), and check organization roles (`OrgGuard`). The web frontend currently stores JWT tokens in `localStorage`; migrating to `HttpOnly; Secure; SameSite` cookies with CSRF protection is tracked as a pre-production security item.
- **SSRF Protection:** Outbound RPC and webhook requests pass through URL validation (`packages/blockchain/src/rpc-security.ts` and `webhook-delivery.ts`) blocking private/loopback/metadata IP ranges, redirects, and unsafe protocols in production. Global chain registration (`POST /api/v1/chains`) is restricted via `PlatformAdminGuard`.
- **Webhook Integrity:** Outbound webhooks include HMAC-SHA256 signatures and redact stored secrets from API responses.
- **Secrets & Private Keys:** `ReleaseRegistry.sol` is non-custodial and never holds user funds. `REGISTRY_SIGNER_PRIVATE_KEY` is strictly optional for development/testnet attestation signing; production deployments must use hardened secret managers or KMS/hardware signers and must replace default development `JWT_*` secrets.
- **On-Chain Data Immutability:** Data written to `ReleaseRegistry.sol` is public and permanent. Never submit confidential source code or sensitive internal identifiers to on-chain fields.
- **Audit Trail:** Organization-scoped mutations record actor user ID, actor API key ID, action, resource, and metadata in `audit_logs`.
- **Independent Audits:** ChainRelease has **not** undergone an independent third-party security audit or formal certification.

See [`docs/security/threat-model.md`](docs/security/threat-model.md) and [`docs/security/smart-contract-security.md`](docs/security/smart-contract-security.md) for detailed security documentation.

---

## Development Status

The status table below reflects direct inspection of the current repository and recorded QA evidence in [`docs/engineering/FINAL_RELEASE_REPORT.md`](docs/engineering/FINAL_RELEASE_REPORT.md):

| Component                                                   | Status                    | Notes                                                                                                                                                          |
| :---------------------------------------------------------- | :------------------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Monorepo architecture & TypeScript workspaces               | **Implemented**           | All 7 workspaces build and typecheck cleanly                                                                                                                   |
| `ReleaseRegistry.sol` & Hardhat suite                       | **Partially Implemented** | Contract implemented and locally tested; live Sepolia deployment & Etherscan verification unverified                                                           |
| Compiler & bytecode/storage diffing                         | **Implemented**           | Real `solc 0.8.24` multi-file compilation, CBOR stripping, storage slot & role diffing implemented                                                             |
| Security analyzer (`solc` AST + heuristic + Slither parser) | **Partially Implemented** | AST & heuristic rules implemented; live `slither` CLI binary unverified on host                                                                                |
| Authentication, RBAC, API key scopes & SSRF protection      | **Implemented**           | Fail-closed scope/role guards, inactive user checks, self-approval block, and RPC SSRF controls implemented; `HttpOnly` cookie & prod secret fail-fast pending |
| PostgreSQL schema & Drizzle migrations                      | **Partially Implemented** | 18-table SQL migration generated and verified on PGlite; live PostgreSQL 16 (`pg.Pool`) unverified                                                             |
| External BullMQ worker (`apps/worker`)                      | **Partially Implemented** | 3-queue worker (`security-scans`, `blockchain-monitoring`, `notifications`) implemented; live Redis 7 unverified                                               |
| EVM event monitoring (`eth_getLogs`)                        | **Partially Implemented** | Real `eth_getLogs` watcher & rule filtering tested on local JSON-RPC; live testnet RPC unverified                                                              |
| Webhook & Slack notifications                               | **Implemented**           | SSRF-protected, HMAC-SHA256 signed delivery & GitHub CI YAML implemented                                                                                       |
| Frontend web application (`apps/web`)                       | **Implemented**           | 12 Next.js App Router pages wired to API; Playwright live Chromium E2E unverified                                                                              |
| Docker & Docker Compose deployment                          | **Partially Implemented** | Multi-stage Dockerfiles & Compose config validated; live Docker daemon build/up unverified                                                                     |
| Sepolia testnet integration                                 | **Planned / Unverified**  | Hardhat Sepolia network configured; live deployment and verification not yet executed                                                                          |

---

## Roadmap

The following phases outline the intended engineering roadmap toward production readiness. These phases represent planned milestones rather than completed releases:

1. **Phase 1 — Security & Infrastructure Hardening:** Production secret fail-fast enforcement, `HttpOnly` cookie + CSRF auth migration, Redis-backed rate limiting, graceful shutdown hooks, live PostgreSQL 16, live Redis 7, external worker verification, and Docker Compose runtime validation.
2. **Phase 2 — Security Analysis Engine:** Live Slither CLI verification inside worker containers, expanded Solidity AST detectors, multi-file compilation edge cases, and false-positive reduction.
3. **Phase 3 — Blockchain Monitoring:** Live EVM testnet/mainnet event watchers, BullMQ recurring scheduling validation, reorg handling verification, and resilient alert delivery.
4. **Phase 4 — Release Attestation & Integrations:** Live `ReleaseRegistry` attestation flows, end-to-end manifest verification, webhook/Slack operational testing, and expanded CI/CD integrations (Hardhat plugin, Foundry, GitLab CI, Jenkins).
5. **Phase 5 — Sepolia & Quality Assurance:** Sepolia testnet deployment, Etherscan contract verification, Playwright live browser E2E test execution, and SDK integration tests.
6. **Phase 6 — Frontend Completion:** Operational polish across release approval interfaces, monitoring dashboards, and role/organization management workflows.
7. **Phase 7 — Production Readiness:** Comprehensive security review, infrastructure and backup/recovery review, performance/load testing, and final `GO/NO-GO` release assessment.

---

## Target Customers

ChainRelease is designed for engineering and security organizations building on EVM networks:

1. **DeFi Protocol Teams:** Managing frequent upgrades across vaults, lending pools, staking, and governance contracts where storage collisions or unauthorized upgrades carry severe risk.
2. **Web3 Development Agencies:** Operating multi-tenant smart contract inventories, security reports, and auditable release histories across multiple client engagements.
3. **Real-World Asset (RWA) Tokenization Platforms:** Enforcing strict contract integrity, role governance, and verifiable release records for regulated or institutional workflows.
4. **DAOs and Blockchain Foundations:** Tracking multisig/admin privilege changes, proxy upgrades, and transparent release provenance.
5. **Smart Contract Security Teams:** Standardizing automated pre-audit triage, finding classification (`verified` vs. `heuristic`), and version-to-version diff review.

---

## Documentation

- [System Architecture](docs/architecture/system-architecture.md)
- [Database Schema](docs/architecture/database-schema.md)
- [API Contracts](docs/architecture/api-contracts.md)
- [Threat Model](docs/security/threat-model.md)
- [Smart Contract Security](docs/security/smart-contract-security.md)
- [Local Setup Guide](docs/development/local-setup.md)
- [Testing Strategy](docs/development/testing.md)
- [Deployment Guide](docs/development/deployment.md)
- [Agent Workflow](docs/development/agent-workflow.md)
- [Final Release Report](docs/engineering/FINAL_RELEASE_REPORT.md)
- [Final Security Audit](docs/engineering/FINAL_SECURITY_AUDIT.md)
- [Changelog](CHANGELOG.md)

---

## Contributing

Contributions are welcome. Before opening a pull request:

1. Fork the repository and create a feature or fix branch.
2. Keep changes scoped and add automated tests for any new or modified behavior.
3. Verify locally that builds, typechecks, and tests pass:
   ```bash
   npm run build
   npm run typecheck
   npm test
   ```
4. Follow the project's security guidelines and never commit secrets, `.env` files, or private keys.

---

## License

This project is licensed under the **MIT License** (matching the `SPDX-License-Identifier: MIT` header in [`contracts/contracts/ReleaseRegistry.sol`](contracts/contracts/ReleaseRegistry.sol)).

_Note: A standalone root `LICENSE` file is not yet present in this repository and should be added prior to public release._

---

## Contact

For bug reports, feature requests, security questions, or architectural discussions, please open an issue or pull request in this repository.

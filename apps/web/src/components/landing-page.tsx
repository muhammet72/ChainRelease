'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Bell,
  CheckCircle2,
  Cpu,
  FileCheck2,
  FileCode2,
  GitBranch,
  KeyRound,
  Layers,
  Lock,
  Menu,
  Radio,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Users,
  X,
} from 'lucide-react';
import { ChainReleaseLogo } from '@/components/logo';
import { useAuth } from '@/components/providers';
import { cn } from '@/components/ui';

type PipelineTabId = 'compile' | 'security' | 'storage' | 'attestation';

interface PipelineStagePreview {
  id: PipelineTabId;
  step: string;
  label: string;
  badge: string;
  badgeTone: string;
  title: string;
  description: string;
  rows: Array<{ key: string; value: string; status?: 'ok' | 'warn' | 'muted' }>;
  footerNote: string;
}

const PIPELINE_PREVIEWS: PipelineStagePreview[] = [
  {
    id: 'compile',
    step: '01',
    label: 'Compile & Hash',
    badge: 'solc 0.8.24',
    badgeTone: 'bg-emerald-500/10 text-emerald-300 ring-emerald-500/25',
    title: 'Deterministic Compilation & CBOR Stripping',
    description:
      'Compiles multi-file Solidity sources with safe OpenZeppelin import resolution, strips CBOR metadata, and fingerprints executable bytecode.',
    rows: [
      { key: 'Contract', value: 'VaultV1.sol -> v1.1.0', status: 'ok' },
      { key: 'Compiler', value: 'solc 0.8.24 (optimizer enabled)', status: 'muted' },
      { key: 'Bytecode Hash', value: '0x9c4e1a2f...8b71d04a', status: 'ok' },
      { key: 'EIP-1967 Proxy', value: '0x1000...0001 -> impl 0x2000...0002', status: 'ok' },
    ],
    footerNote: 'Executable bytecode verified independently of metadata hash drift.',
  },
  {
    id: 'security',
    step: '02',
    label: 'AST Security',
    badge: 'Two-Tier Analysis',
    badgeTone: 'bg-amber-500/10 text-amber-300 ring-amber-500/25',
    title: 'Verified AST Rules + Heuristic Patterns',
    description:
      'Separates deterministic solc AST detections and Slither JSON findings from heuristic warnings so teams never mistake heuristics for formal proof.',
    rows: [
      { key: 'CR-VERIFIED-REENTRANCY', value: '0 critical state-after-call paths', status: 'ok' },
      { key: 'CR-VERIFIED-SELFDESTRUCT', value: 'Not present in AST', status: 'ok' },
      { key: 'CR-VERIFIED-UNPROTECTED-INIT', value: 'Initializer guarded', status: 'ok' },
      { key: 'CR-HEURISTIC-TIMESTAMP', value: '1 informational warning (line 42)', status: 'warn' },
    ],
    footerNote: 'Static analysis accelerates review and never replaces manual audits or formal verification.',
  },
  {
    id: 'storage',
    step: '03',
    label: 'Storage Diff',
    badge: 'Slot-Safe Upgrade',
    badgeTone: 'bg-emerald-500/10 text-emerald-300 ring-emerald-500/25',
    title: 'Slot-by-Slot Storage Layout & Role Diffing',
    description:
      'Compares candidate contract versions against the active baseline to catch silent slot collisions and privilege shifts before deployment.',
    rows: [
      { key: 'Slot 0 (owner)', value: 'address — unchanged', status: 'ok' },
      { key: 'Slot 1 (totalDeposits)', value: 'uint256 — unchanged', status: 'ok' },
      { key: 'Slot 2 (paused)', value: 'bool — unchanged', status: 'ok' },
      { key: 'Slot 3 (+ appended)', value: 'uint16 withdrawalFeeBps — safe append', status: 'ok' },
    ],
    footerNote: 'Overall upgrade risk classified as SAFE. Zero slot overwrites detected.',
  },
  {
    id: 'attestation',
    step: '04',
    label: 'On-Chain Proof',
    badge: 'ReleaseRegistry.sol',
    badgeTone: 'bg-emerald-500/10 text-emerald-300 ring-emerald-500/25',
    title: 'Multi-Party Approval & Tamper-Evident Registry',
    description:
      'Generates a canonical JSON ReleaseManifest hashed with Keccak-256, enforces independent reviewer sign-off, and anchors hashes on-chain.',
    rows: [
      { key: 'Manifest Hash', value: '0x7a4f31bc...e90211c4', status: 'ok' },
      { key: 'Approval Gate', value: '2/2 reviewers approved (self-approval blocked)', status: 'ok' },
      { key: 'Registry Contract', value: 'ReleaseRegistry.sol (non-custodial)', status: 'ok' },
      { key: 'Verification State', value: 'VERIFIED_ONCHAIN', status: 'ok' },
    ],
    footerNote: 'Zero ETH custody. ReleaseRegistry rejects all incoming value transfers via FundsNotAccepted().',
  },
];

const RISK_CARDS = [
  {
    icon: Layers,
    title: 'Silent Storage Collisions',
    description:
      'A single reordered state variable in an EIP-1967 proxy upgrade can corrupt protocol accounting. ChainRelease diffs every storage slot before release sign-off.',
  },
  {
    icon: ShieldAlert,
    title: 'Unchecked Self-Approvals',
    description:
      'Shipping contracts without independent security review creates single-point failure. ChainRelease enforces role-based approval gates with strict self-approval blocking.',
  },
  {
    icon: Radio,
    title: 'Blind Post-Deploy Mutations',
    description:
      'Unexpected proxy upgrades, ownership transfers, or role grants can go unnoticed for hours. ChainRelease continuously watches EVM event logs and dispatches instant alerts.',
  },
];

const LIFECYCLE_STEPS = [
  {
    step: '01',
    icon: FileCode2,
    title: 'Compile & Fingerprint',
    summary:
      'Upload or push Solidity contracts from CI/CD. ChainRelease compiles with real solc 0.8.24, resolves multi-file and OpenZeppelin imports safely, strips CBOR metadata, and records deterministic bytecode and ABI hashes.',
    tags: ['solc 0.8.24', 'CBOR Strip', 'EIP-1967 Detection'],
  },
  {
    step: '02',
    icon: ShieldCheck,
    title: 'Two-Tier Static Security Analysis',
    summary:
      'Trigger asynchronous security scans powered by real solc AST traversal (reentrancy, selfdestruct, unprotected initializers, delegatecall) alongside heuristic rules and Slither JSON ingestion.',
    tags: ['Verified AST', 'Heuristic Tier', 'Slither JSON'],
  },
  {
    step: '03',
    icon: Layers,
    title: 'Storage Layout & Role Diffing',
    summary:
      'Compare any new contract version against a baseline release. Inspect slot-by-slot storage layout deltas, bytecode size changes, and access-control role modifications with automated risk classification.',
    tags: ['Slot-by-Slot Diff', 'Role Changes', 'Risk Score'],
  },
  {
    step: '04',
    icon: FileCheck2,
    title: 'Manifests & Multi-Party Approval Gates',
    summary:
      'Package compilation artifacts, diff reports, and metadata into a canonical lexicographical JSON ReleaseManifest with a deterministic Keccak-256 hash. Require independent reviewer approvals with database-locked concurrency safety.',
    tags: ['Keccak-256 Manifest', 'No Self-Approval', 'RBAC Gate'],
  },
  {
    step: '05',
    icon: Lock,
    title: 'Non-Custodial On-Chain Attestation',
    summary:
      'Anchor approved bytes32 manifest, bytecode, and storage-layout hashes to ReleaseRegistry.sol (OpenZeppelin AccessControl + Pausable). Verify any release directly against live EVM state with clear on-chain vs. local status labels.',
    tags: ['ReleaseRegistry.sol', 'Zero Custody', 'Revocable'],
  },
  {
    step: '06',
    icon: Activity,
    title: 'Continuous EVM Monitoring & Alerting',
    summary:
      'Configure per-contract monitoring rules using eth_getLogs with reorg lookback. Detect Upgraded, OwnershipTransferred, RoleGranted, and RoleRevoked events and route alerts to Slack, HMAC-SHA256 webhooks, and in-app notifications.',
    tags: ['eth_getLogs', 'HMAC Webhooks', 'Slack Alerts'],
  },
];

const CAPABILITIES = [
  {
    icon: Users,
    title: 'Multi-Tenant Organizations & RBAC',
    description:
      'Isolate protocols by organization with five granular roles: owner, admin, reviewer, developer, and viewer. Every mutation is validated against live organization membership.',
  },
  {
    icon: KeyRound,
    title: 'Scoped API Keys & Rotation',
    description:
      'Issue least-privilege machine keys scoped to read, write, scan, release, or monitor. Keys are stored as SHA-256 hashes with expiration policies, instant rotation, and revocation.',
  },
  {
    icon: GitBranch,
    title: 'GitHub Actions CI & TypeScript SDK',
    description:
      'Automate contract registration, scanning, and release drafting directly from pull requests using @chainrelease/sdk and generated GitHub Actions workflows.',
  },
  {
    icon: ShieldCheck,
    title: 'SSRF-Hardened EVM RPC Engine',
    description:
      'Every external RPC endpoint and webhook target passes strict private-IP, loopback, metadata, redirect, and DNS-rebinding protection before a single packet leaves the server.',
  },
  {
    icon: Bell,
    title: 'Signed Webhooks & Alert Center',
    description:
      'Deliver critical security findings and on-chain governance events to Slack or custom HTTP endpoints signed with HMAC-SHA256 and backed by automatic retry queues.',
  },
  {
    icon: Terminal,
    title: 'Complete Organization Audit Trail',
    description:
      'Every project update, contract version, scan trigger, approval decision, and API key action is recorded with actor identity—user or API key—for compliance readiness.',
  },
];

const ARCHITECTURE_NODES = [
  {
    label: 'Source & CI/CD',
    detail: 'Solidity ^0.8.24, GitHub Actions, @chainrelease/sdk',
  },
  {
    label: 'Control Plane API',
    detail: 'NestJS, Drizzle ORM, Multi-Tenant RBAC, Scoped API Keys',
  },
  {
    label: 'Analysis & Queue',
    detail: 'solc AST Engine, Storage Differ, BullMQ Async Workers',
  },
  {
    label: 'On-Chain Registry',
    detail: 'ReleaseRegistry.sol, viem RPC, EIP-1967 Verification',
  },
  {
    label: 'Monitoring & Alerts',
    detail: 'eth_getLogs Watcher, Slack, HMAC-SHA256 Webhooks',
  },
];

export function LandingPage() {
  const { session, hydrated } = useAuth();
  const [activeTab, setActiveTab] = useState<PipelineTabId>('compile');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const currentPreview =
    PIPELINE_PREVIEWS.find((item) => item.id === activeTab) ?? PIPELINE_PREVIEWS[0];

  return (
    <div className="min-h-screen bg-[#09090b] text-zinc-100 selection:bg-emerald-500/30 selection:text-emerald-100">
      {/* Top Navigation */}
      <header className="sticky top-0 z-50 border-b border-zinc-800/80 bg-[#09090b]/85 backdrop-blur-md">
        <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6 lg:px-8">
          <Link
            href="/"
            className="rounded-lg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500"
          >
            <ChainReleaseLogo size="sm" showWordmark />
          </Link>

          <nav aria-label="Primary navigation" className="hidden items-center gap-8 lg:flex">
            <a
              href="#workflow"
              className="text-sm font-medium text-zinc-400 transition-colors hover:text-zinc-100"
            >
              How It Works
            </a>
            <a
              href="#capabilities"
              className="text-sm font-medium text-zinc-400 transition-colors hover:text-zinc-100"
            >
              Capabilities
            </a>
            <a
              href="#security"
              className="text-sm font-medium text-zinc-400 transition-colors hover:text-zinc-100"
            >
              Security Model
            </a>
            <a
              href="#architecture"
              className="text-sm font-medium text-zinc-400 transition-colors hover:text-zinc-100"
            >
              Architecture
            </a>
          </nav>

          <div className="hidden items-center gap-3 lg:flex">
            {hydrated && session ? (
              <>
                <Link
                  href="/login"
                  className="rounded-lg px-3.5 py-2 text-sm font-medium text-zinc-300 transition-colors hover:text-zinc-50"
                >
                  Switch Account
                </Link>
                <Link
                  href="/dashboard"
                  className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-zinc-950 transition-colors hover:bg-emerald-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:ring-offset-2 focus-visible:ring-offset-[#09090b]"
                >
                  Open Dashboard
                  <ArrowRight className="h-4 w-4" />
                </Link>
              </>
            ) : (
              <>
                <Link
                  href="/login"
                  className="rounded-lg px-3.5 py-2 text-sm font-medium text-zinc-300 transition-colors hover:bg-zinc-900 hover:text-zinc-50"
                >
                  Sign In
                </Link>
                <Link
                  href="/register"
                  className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-zinc-950 transition-colors hover:bg-emerald-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:ring-offset-2 focus-visible:ring-offset-[#09090b]"
                >
                  Get Started
                  <ArrowRight className="h-4 w-4" />
                </Link>
              </>
            )}
          </div>

          <button
            type="button"
            onClick={() => setMobileMenuOpen((prev) => !prev)}
            className="inline-flex items-center justify-center rounded-lg border border-zinc-800 p-2 text-zinc-400 hover:bg-zinc-900 hover:text-zinc-100 lg:hidden"
            aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
          >
            {mobileMenuOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
          </button>
        </div>

        {/* Mobile Drawer */}
        {mobileMenuOpen && (
          <div className="border-t border-zinc-800/80 bg-[#0d0d11] px-4 py-4 lg:hidden">
            <div className="flex flex-col space-y-3">
              <a
                href="#workflow"
                onClick={() => setMobileMenuOpen(false)}
                className="text-sm font-medium text-zinc-300 hover:text-zinc-50"
              >
                How It Works
              </a>
              <a
                href="#capabilities"
                onClick={() => setMobileMenuOpen(false)}
                className="text-sm font-medium text-zinc-300 hover:text-zinc-50"
              >
                Capabilities
              </a>
              <a
                href="#security"
                onClick={() => setMobileMenuOpen(false)}
                className="text-sm font-medium text-zinc-300 hover:text-zinc-50"
              >
                Security Model
              </a>
              <a
                href="#architecture"
                onClick={() => setMobileMenuOpen(false)}
                className="text-sm font-medium text-zinc-300 hover:text-zinc-50"
              >
                Architecture
              </a>
              <div className="flex flex-col gap-2 border-t border-zinc-800 pt-3">
                <Link
                  href="/login"
                  className="inline-flex items-center justify-center rounded-lg border border-zinc-800 bg-zinc-900 px-4 py-2 text-sm font-medium text-zinc-200"
                >
                  Sign In
                </Link>
                <Link
                  href={hydrated && session ? '/dashboard' : '/register'}
                  className="inline-flex items-center justify-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-zinc-950"
                >
                  {hydrated && session ? 'Open Dashboard' : 'Get Started'}
                  <ArrowRight className="h-4 w-4" />
                </Link>
              </div>
            </div>
          </div>
        )}
      </header>

      <main>
        {/* Hero Section */}
        <section className="relative overflow-hidden border-b border-zinc-800/80">
          <div
            aria-hidden="true"
            className="bg-engineering-grid pointer-events-none absolute inset-0 opacity-60 [mask-image:radial-gradient(ellipse_at_top,black_30%,transparent_78%)]"
          />
          <div
            aria-hidden="true"
            className="pointer-events-none absolute left-1/2 top-0 h-[420px] w-[760px] -translate-x-1/2 rounded-full bg-emerald-500/10 blur-[120px]"
          />

          <div className="relative mx-auto max-w-7xl px-4 pb-20 pt-16 sm:px-6 lg:px-8 lg:pb-24 lg:pt-20">
            <div className="grid items-start gap-12 lg:grid-cols-12 lg:gap-10">
              {/* Left Column: Core Positioning */}
              <div className="lg:col-span-6 lg:pt-4">
                <div className="mb-6 inline-flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-300">
                  <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                  Non-Custodial Smart Contract Release Control Plane
                </div>

                <h1 className="text-4xl font-semibold tracking-tight text-zinc-50 sm:text-5xl lg:text-[54px] lg:leading-[1.08]">
                  Secure every contract.{' '}
                  <span className="text-emerald-400">Verify every release.</span>
                </h1>

                <p className="mt-6 max-w-xl text-base leading-relaxed text-zinc-400 sm:text-lg">
                  ChainRelease is an end-to-end release governance and security platform for EVM
                  smart contract teams. Compile Solidity deterministically, run AST static analysis,
                  diff EIP-1967 storage layouts, enforce multi-party approval gates, anchor proofs
                  on-chain, and monitor live deployments from one control plane.
                </p>

                <div className="mt-8 flex flex-col gap-3 sm:flex-row sm:items-center">
                  <Link
                    href="/login"
                    className="inline-flex items-center justify-center gap-2 rounded-lg bg-emerald-500 px-5 py-3 text-sm font-semibold text-zinc-950 transition-colors hover:bg-emerald-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:ring-offset-2 focus-visible:ring-offset-[#09090b]"
                  >
                    Sign In to Console
                    <ArrowRight className="h-4 w-4" />
                  </Link>
                  <Link
                    href="/register"
                    className="inline-flex items-center justify-center gap-2 rounded-lg border border-zinc-800 bg-[#111115] px-5 py-3 text-sm font-medium text-zinc-200 transition-colors hover:border-zinc-700 hover:bg-[#18181d] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-zinc-500"
                  >
                    Create Organization Workspace
                  </Link>
                </div>

                <p className="mt-4 text-xs text-zinc-500">
                  Want to test immediately? Open{' '}
                  <Link href="/login" className="font-medium text-emerald-400 hover:underline">
                    Sign In
                  </Link>{' '}
                  and launch a pre-seeded Live Sample Workspace in one click.
                </p>

                {/* Key Platform Invariants */}
                <dl className="mt-10 grid grid-cols-3 gap-6 border-t border-zinc-800/80 pt-8">
                  <div>
                    <dt className="text-xs font-medium text-zinc-500">Custody Model</dt>
                    <dd className="mt-1 font-mono text-sm font-semibold text-zinc-100">
                      Zero Keys / ETH
                    </dd>
                  </div>
                  <div>
                    <dt className="text-xs font-medium text-zinc-500">Compiler Engine</dt>
                    <dd className="mt-1 font-mono text-sm font-semibold text-zinc-100">
                      Real solc AST
                    </dd>
                  </div>
                  <div>
                    <dt className="text-xs font-medium text-zinc-500">Attestation</dt>
                    <dd className="mt-1 font-mono text-sm font-semibold text-zinc-100">
                      Keccak-256 Proof
                    </dd>
                  </div>
                </dl>
              </div>

              {/* Right Column: Interactive Pipeline Preview */}
              <div className="lg:col-span-6">
                <div className="overflow-hidden rounded-2xl border border-zinc-800 bg-[#111115] shadow-2xl shadow-black/50">
                  {/* Window Header */}
                  <div className="flex items-center justify-between border-b border-zinc-800 bg-[#0d0d11] px-4 py-3">
                    <div className="flex items-center gap-2">
                      <span className="h-2.5 w-2.5 rounded-full bg-zinc-700" />
                      <span className="h-2.5 w-2.5 rounded-full bg-zinc-700" />
                      <span className="h-2.5 w-2.5 rounded-full bg-emerald-500/80" />
                      <span className="ml-2 font-mono text-xs text-zinc-400">
                        chainrelease / treasury-vault / v1.1.0
                      </span>
                    </div>
                    <span className="rounded-full bg-emerald-500/10 px-2.5 py-0.5 font-mono text-[11px] font-medium text-emerald-400 ring-1 ring-emerald-500/25">
                      Interactive Preview
                    </span>
                  </div>

                  {/* Interactive Stage Tabs */}
                  <div
                    role="tablist"
                    aria-label="Release pipeline stages"
                    className="grid grid-cols-2 gap-1 border-b border-zinc-800 bg-[#0d0d11]/60 p-2 sm:grid-cols-4"
                  >
                    {PIPELINE_PREVIEWS.map((stage) => {
                      const active = stage.id === activeTab;
                      return (
                        <button
                          key={stage.id}
                          type="button"
                          role="tab"
                          aria-selected={active}
                          onClick={() => setActiveTab(stage.id)}
                          className={cn(
                            'flex flex-col items-start rounded-lg px-3 py-2 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500',
                            active
                              ? 'bg-[#18181d] text-zinc-50 ring-1 ring-emerald-500/30'
                              : 'text-zinc-400 hover:bg-zinc-900/80 hover:text-zinc-200',
                          )}
                        >
                          <span className="font-mono text-[10px] text-emerald-400">
                            {stage.step}
                          </span>
                          <span className="text-xs font-medium">{stage.label}</span>
                        </button>
                      );
                    })}
                  </div>

                  {/* Active Stage Panel */}
                  <div className="p-5 sm:p-6">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h2 className="text-base font-semibold text-zinc-100">
                        {currentPreview.title}
                      </h2>
                      <span
                        className={cn(
                          'inline-flex items-center rounded-md px-2 py-0.5 font-mono text-[11px] font-medium ring-1',
                          currentPreview.badgeTone,
                        )}
                      >
                        {currentPreview.badge}
                      </span>
                    </div>

                    <p className="mt-2 text-xs leading-relaxed text-zinc-400">
                      {currentPreview.description}
                    </p>

                    <div className="mt-5 divide-y divide-zinc-800/80 rounded-xl border border-zinc-800 bg-[#09090b]">
                      {currentPreview.rows.map((row) => (
                        <div
                          key={row.key}
                          className="flex flex-col justify-between gap-1 px-4 py-3 sm:flex-row sm:items-center"
                        >
                          <span className="font-mono text-xs text-zinc-400">{row.key}</span>
                          <span
                            className={cn(
                              'inline-flex items-center gap-1.5 font-mono text-xs font-medium',
                              row.status === 'ok' && 'text-emerald-400',
                              row.status === 'warn' && 'text-amber-400',
                              row.status === 'muted' && 'text-zinc-300',
                            )}
                          >
                            {row.status === 'ok' && <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />}
                            {row.status === 'warn' && (
                              <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                            )}
                            {row.value}
                          </span>
                        </div>
                      ))}
                    </div>

                    <div className="mt-4 flex items-center justify-between gap-3 text-[11px] text-zinc-500">
                      <span>{currentPreview.footerNote}</span>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Problem Statement Strip */}
        <section className="border-b border-zinc-800/80 bg-[#0d0d11]/50 py-16">
          <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
            <div className="max-w-2xl">
              <p className="font-mono text-xs font-medium uppercase tracking-wider text-emerald-400">
                Why ChainRelease
              </p>
              <h2 className="mt-2 text-2xl font-semibold tracking-tight text-zinc-50 sm:text-3xl">
                Smart contract releases fail in the gaps between code and chain.
              </h2>
            </div>

            <div className="mt-10 grid gap-8 md:grid-cols-3">
              {RISK_CARDS.map((card) => {
                const Icon = card.icon;
                return (
                  <div
                    key={card.title}
                    className="border-l border-zinc-800 pl-5 transition-colors hover:border-emerald-500/50"
                  >
                    <div className="mb-3 inline-flex h-9 w-9 items-center justify-center rounded-lg bg-zinc-900 text-emerald-400 ring-1 ring-zinc-800">
                      <Icon className="h-4 w-4" />
                    </div>
                    <h3 className="text-base font-semibold text-zinc-100">{card.title}</h3>
                    <p className="mt-2 text-sm leading-relaxed text-zinc-400">{card.description}</p>
                  </div>
                );
              })}
            </div>
          </div>
        </section>

        {/* A-to-Z Release Lifecycle */}
        <section id="workflow" className="border-b border-zinc-800/80 py-20">
          <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
            <div className="max-w-2xl">
              <p className="font-mono text-xs font-medium uppercase tracking-wider text-emerald-400">
                End-to-End Lifecycle
              </p>
              <h2 className="mt-2 text-3xl font-semibold tracking-tight text-zinc-50 sm:text-4xl">
                From Solidity source to monitored production, A to Z.
              </h2>
              <p className="mt-3 text-base leading-relaxed text-zinc-400">
                Every release moves through six verifiable stages—eliminating guesswork before
                deployment and blind spots after deployment.
              </p>
            </div>

            <div className="mt-12 grid gap-6 md:grid-cols-2 lg:grid-cols-3">
              {LIFECYCLE_STEPS.map((item) => {
                const Icon = item.icon;
                return (
                  <article
                    key={item.step}
                    className="flex flex-col justify-between rounded-xl border border-zinc-800/90 bg-[#111115] p-6 transition-colors hover:border-zinc-700"
                  >
                    <div>
                      <div className="flex items-center justify-between">
                        <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-emerald-500/10 text-emerald-400 ring-1 ring-emerald-500/20">
                          <Icon className="h-5 w-5" />
                        </div>
                        <span className="font-mono text-xs font-semibold text-zinc-500">
                          STEP {item.step}
                        </span>
                      </div>

                      <h3 className="mt-5 text-lg font-semibold text-zinc-100">{item.title}</h3>
                      <p className="mt-2 text-sm leading-relaxed text-zinc-400">{item.summary}</p>
                    </div>

                    <div className="mt-6 flex flex-wrap gap-2 border-t border-zinc-800/80 pt-4">
                      {item.tags.map((tag) => (
                        <span
                          key={tag}
                          className="rounded-md bg-zinc-900 px-2 py-0.5 font-mono text-[11px] text-zinc-300 ring-1 ring-zinc-800"
                        >
                          {tag}
                        </span>
                      ))}
                    </div>
                  </article>
                );
              })}
            </div>
          </div>
        </section>

        {/* Core Platform Capabilities */}
        <section id="capabilities" className="border-b border-zinc-800/80 bg-[#0d0d11]/40 py-20">
          <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
            <div className="flex flex-col justify-between gap-4 md:flex-row md:items-end">
              <div className="max-w-2xl">
                <p className="font-mono text-xs font-medium uppercase tracking-wider text-emerald-400">
                  Platform Capabilities
                </p>
                <h2 className="mt-2 text-3xl font-semibold tracking-tight text-zinc-50 sm:text-4xl">
                  Built for protocol engineering &amp; security teams.
                </h2>
              </div>
              <Link
                href="/login"
                className="inline-flex items-center gap-1.5 text-sm font-medium text-emerald-400 hover:text-emerald-300"
              >
                Explore inside the console
                <ArrowRight className="h-4 w-4" />
              </Link>
            </div>

            <div className="mt-12 grid gap-6 sm:grid-cols-2 lg:grid-cols-3">
              {CAPABILITIES.map((cap) => {
                const Icon = cap.icon;
                return (
                  <div
                    key={cap.title}
                    className="rounded-xl border border-zinc-800/80 bg-[#111115] p-6"
                  >
                    <Icon className="h-5 w-5 text-emerald-400" />
                    <h3 className="mt-4 text-base font-semibold text-zinc-100">{cap.title}</h3>
                    <p className="mt-2 text-sm leading-relaxed text-zinc-400">{cap.description}</p>
                  </div>
                );
              })}
            </div>
          </div>
        </section>

        {/* Non-Custodial Security Model */}
        <section id="security" className="border-b border-zinc-800/80 py-20">
          <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
            <div className="overflow-hidden rounded-2xl border border-emerald-500/25 bg-gradient-to-br from-[#111115] via-[#0e1513] to-[#111115] p-8 sm:p-10">
              <div className="grid gap-8 lg:grid-cols-12 lg:items-center">
                <div className="lg:col-span-7">
                  <div className="inline-flex items-center gap-2 font-mono text-xs uppercase tracking-wider text-emerald-400">
                    <Lock className="h-3.5 w-3.5" />
                    Security-First Design
                  </div>
                  <h2 className="mt-3 text-2xl font-semibold tracking-tight text-zinc-50 sm:text-3xl">
                    Read-only, non-custodial governance with radical honesty.
                  </h2>
                  <p className="mt-3 max-w-2xl text-sm leading-relaxed text-zinc-300 sm:text-base">
                    ChainRelease never holds your protocol&apos;s deployer keys or user funds. Every
                    security scan distinguishes deterministic AST checks from heuristic warnings,
                    and every on-chain verification clearly distinguishes live RPC attestations
                    from local simulations.
                  </p>
                </div>

                <div className="space-y-3 lg:col-span-5">
                  {[
                    'Zero ETH custody — ReleaseRegistry reverts all transfers',
                    'Two-gate API key auth: live OrgRole + fail-closed scopes',
                    'Row-locked release approvals prevent self-approval races',
                    'IP-pinned, redirect-free RPC & webhook SSRF protection',
                  ].map((point) => (
                    <div
                      key={point}
                      className="flex items-start gap-2.5 rounded-lg border border-zinc-800/80 bg-[#09090b]/80 px-3.5 py-2.5 text-xs text-zinc-200"
                    >
                      <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                      <span>{point}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* System Architecture */}
        <section id="architecture" className="border-b border-zinc-800/80 bg-[#0d0d11]/40 py-20">
          <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
            <div className="max-w-2xl">
              <p className="font-mono text-xs font-medium uppercase tracking-wider text-emerald-400">
                System Architecture
              </p>
              <h2 className="mt-2 text-2xl font-semibold tracking-tight text-zinc-50 sm:text-3xl">
                Modular monorepo engineered for deterministic verification.
              </h2>
            </div>

            <div className="mt-10 grid gap-4 md:grid-cols-5">
              {ARCHITECTURE_NODES.map((node, index) => (
                <div
                  key={node.label}
                  className="relative flex flex-col justify-between rounded-xl border border-zinc-800 bg-[#111115] p-5"
                >
                  <div>
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-[11px] font-semibold text-emerald-400">
                        0{index + 1}
                      </span>
                      <Cpu className="h-4 w-4 text-zinc-600" />
                    </div>
                    <h3 className="mt-3 text-sm font-semibold text-zinc-100">{node.label}</h3>
                    <p className="mt-2 font-mono text-[11px] leading-relaxed text-zinc-400">
                      {node.detail}
                    </p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* Final Call to Action */}
        <section className="py-20">
          <div className="mx-auto max-w-4xl px-4 text-center sm:px-6 lg:px-8">
            <div className="mx-auto mb-6 flex justify-center">
              <ChainReleaseLogo size="lg" />
            </div>
            <h2 className="text-3xl font-semibold tracking-tight text-zinc-50 sm:text-4xl">
              Ready to govern every smart contract release?
            </h2>
            <p className="mx-auto mt-4 max-w-xl text-base text-zinc-400">
              Sign in to your ChainRelease workspace or provision an interactive sample workspace on
              the login screen to inspect live compilation, AST scans, and release diffs.
            </p>
            <div className="mt-8 flex flex-col justify-center gap-3 sm:flex-row">
              <Link
                href="/login"
                className="inline-flex items-center justify-center gap-2 rounded-lg bg-emerald-500 px-6 py-3 text-sm font-semibold text-zinc-950 transition-colors hover:bg-emerald-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:ring-offset-2 focus-visible:ring-offset-[#09090b]"
              >
                Sign In to ChainRelease
                <ArrowRight className="h-4 w-4" />
              </Link>
              <Link
                href="/register"
                className="inline-flex items-center justify-center gap-2 rounded-lg border border-zinc-800 bg-[#111115] px-6 py-3 text-sm font-medium text-zinc-200 transition-colors hover:border-zinc-700 hover:bg-[#18181d]"
              >
                Create New Workspace
              </Link>
            </div>
          </div>
        </section>
      </main>

      {/* Footer */}
      <footer className="border-t border-zinc-800/80 bg-[#0d0d11]/60 py-10">
        <div className="mx-auto flex max-w-7xl flex-col items-start justify-between gap-6 px-4 sm:flex-row sm:items-center sm:px-6 lg:px-8">
          <div>
            <ChainReleaseLogo size="sm" showWordmark showSubtext />
            <p className="mt-2 text-xs text-zinc-500">
              Non-custodial smart contract release governance, security analysis &amp; EVM
              monitoring.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-6 text-xs text-zinc-400">
            <a href="#workflow" className="hover:text-zinc-100">
              How It Works
            </a>
            <a href="#capabilities" className="hover:text-zinc-100">
              Capabilities
            </a>
            <a href="#security" className="hover:text-zinc-100">
              Security
            </a>
            <Link href="/login" className="font-medium text-emerald-400 hover:text-emerald-300">
              Sign In
            </Link>
            <Link href="/register" className="hover:text-zinc-100">
              Register
            </Link>
          </div>
        </div>
      </footer>
    </div>
  );
}

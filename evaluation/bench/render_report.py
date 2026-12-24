#!/usr/bin/env python3
"""Render a 100% offline, white-theme HTML benchmark dashboard from baselines/ and history/."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True

from corpus import BASELINES_DIR, HISTORY_DIR, REPORT_PATH
from full_corpus import diff_sweeps, validate_snapshot
from run_comparison import COMPARISON, SNAPSHOT, summary

HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<link rel="icon" href="data:,">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Revium vs External Decompilers — Development-Corpus Benchmark</title>
<style>
  :root {
    --bg: #f8fafc;
    --surface: #ffffff;
    --surface-subtle: #f1f5f9;
    --border: #e2e8f0;
    --border-strong: #cbd5e1;
    --ink: #0f172a;
    --ink-secondary: #475569;
    --ink-muted: #64748b;

    --revium: #2563eb;
    --revium-dark: #1d4ed8;
    --revium-soft: #eff6ff;
    --revium-border: #bfdbfe;

    --ghidra: #d97706;
    --ghidra-dark: #b45309;
    --ghidra-soft: #fffbeb;
    --ghidra-border: #fde68a;

    --ok: #059669;
    --ok-soft: #ecfdf5;
    --ok-border: #a7f3d0;

    --slate: #475569;
    --slate-soft: #f1f5f9;
    --slate-border: #cbd5e1;

    --danger: #dc2626;
    --danger-soft: #fef2f2;
    --danger-border: #fecaca;

    --cyan: #0284c7;
    --violet: #7c3aed;

    --font-sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    --font-mono: "JetBrains Mono", "SF Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --radius: 10px;
    --shadow-sm: 0 1px 2px rgba(15, 23, 42, 0.05);
  }

  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    background: var(--bg);
    color: var(--ink);
    font-family: var(--font-sans);
    font-size: 14px;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }

  .container {
    max-width: 1440px;
    margin: 0 auto;
    padding: 24px 28px 64px;
  }

  /* Header */
  .header {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 20px 24px;
    box-shadow: var(--shadow-sm);
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    margin-bottom: 20px;
  }
  .header-left h1 {
    margin: 0 0 4px 0;
    font-size: 21px;
    font-weight: 700;
    letter-spacing: -0.02em;
    color: var(--ink);
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }
  .header-sub {
    color: var(--ink-secondary);
    font-size: 13px;
    margin: 0;
  }
  .header-badges {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
  }

  /* Badges */
  .pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 3px 9px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
    border: 1px solid transparent;
    white-space: nowrap;
  }
  .pill-revium { background: var(--revium-soft); color: var(--revium-dark); border-color: var(--revium-border); }
  .pill-ghidra { background: var(--ghidra-soft); color: var(--ghidra-dark); border-color: var(--ghidra-border); }
  .pill-ok { background: var(--ok-soft); color: var(--ok); border-color: var(--ok-border); }
  .pill-slate { background: var(--slate-soft); color: var(--slate); border-color: var(--slate-border); }
  .pill-danger { background: var(--danger-soft); color: var(--danger); border-color: var(--danger-border); }
  .pill-mono { font-family: var(--font-mono); font-size: 11.5px; font-weight: 500; }

  /* KPI Grid */
  .kpi-grid {
    display: grid;
    grid-template-columns: repeat(5, minmax(0, 1fr));
    gap: 14px;
    margin-bottom: 20px;
  }
  @media (max-width: 1150px) {
    .kpi-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  }
  @media (max-width: 720px) {
    .kpi-grid { grid-template-columns: repeat(1, minmax(0, 1fr)); }
  }
  .kpi-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 16px 18px;
    box-shadow: var(--shadow-sm);
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .kpi-label {
    font-size: 11.5px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--ink-muted);
  }
  .kpi-main {
    display: flex;
    align-items: baseline;
    gap: 8px;
    flex-wrap: wrap;
  }
  .kpi-value {
    font-size: 26px;
    font-weight: 700;
    letter-spacing: -0.025em;
    color: var(--ink);
  }
  .kpi-value.revium { color: var(--revium); }
  .kpi-delta {
    font-size: 12px;
    font-weight: 600;
    color: var(--ok);
    background: var(--ok-soft);
    padding: 1px 6px;
    border-radius: 6px;
  }
  .kpi-compare {
    font-size: 12.5px;
    color: var(--ink-secondary);
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding-top: 6px;
    border-top: 1px solid var(--surface-subtle);
    gap: 6px;
  }
  .kpi-compare strong { color: var(--ink); font-weight: 600; }
  .kpi-bar {
    height: 5px;
    border-radius: 99px;
    background: var(--surface-subtle);
    overflow: hidden;
    margin-top: 2px;
  }
  .kpi-bar-fill {
    height: 100%;
    border-radius: 99px;
    background: var(--revium);
  }

  /* Cards & Sections */
  .section-grid-2 {
    display: grid;
    grid-template-columns: minmax(0, 1.15fr) minmax(0, 1fr);
    gap: 16px;
    margin-bottom: 20px;
  }
  @media (max-width: 1060px) {
    .section-grid-2 { grid-template-columns: minmax(0, 1fr); }
  }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    box-shadow: var(--shadow-sm);
    margin-bottom: 20px;
    overflow: hidden;
  }
  .section-grid-2 .card { margin-bottom: 0; }
  .card-header {
    padding: 14px 20px;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    background: var(--surface);
  }
  .card-title {
    margin: 0;
    font-size: 15px;
    font-weight: 700;
    color: var(--ink);
  }
  .card-subtitle {
    font-size: 12.5px;
    color: var(--ink-muted);
  }
  .card-body {
    padding: 16px 20px;
  }
  .card-body.flush { padding: 0; }

  /* Tables */
  .table-wrap {
    overflow-x: auto;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
  }
  th {
    text-align: left;
    font-size: 11.5px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.03em;
    color: var(--ink-muted);
    background: var(--bg);
    padding: 9px 14px;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
  }
  td {
    padding: 9px 14px;
    border-bottom: 1px solid var(--surface-subtle);
    color: var(--ink);
    vertical-align: middle;
  }
  tr:last-child td { border-bottom: none; }
  .num { text-align: right; font-variant-numeric: tabular-nums; }
  .mono { font-family: var(--font-mono); font-size: 12.2px; }

  /* Chart */
  .chart-wrap {
    width: 100%;
    overflow-x: auto;
  }
  .chart-legend {
    display: flex;
    flex-wrap: wrap;
    gap: 14px;
    font-size: 12px;
    color: var(--ink-secondary);
    margin-top: 8px;
  }
  .legend-item {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .swatch {
    width: 10px;
    height: 10px;
    border-radius: 3px;
    display: inline-block;
  }
  .swatch-line {
    width: 16px;
    height: 0;
    border-top: 2px dashed var(--ghidra);
    display: inline-block;
  }

  /* Explorer Controls */
  .toolbar {
    padding: 12px 18px;
    background: var(--bg);
    border-bottom: 1px solid var(--border);
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
    justify-content: space-between;
  }
  .toolbar-group {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    align-items: center;
  }
  .tab-btn {
    border: 1px solid var(--border);
    background: var(--surface);
    color: var(--ink-secondary);
    font-family: var(--font-sans);
    font-size: 12.5px;
    font-weight: 600;
    padding: 5px 11px;
    border-radius: 7px;
    cursor: pointer;
    transition: all 0.12s ease;
  }
  .tab-btn:hover { border-color: var(--border-strong); color: var(--ink); }
  .tab-btn.active {
    background: var(--revium);
    border-color: var(--revium);
    color: #ffffff;
  }
  .select-input, .search-input {
    border: 1px solid var(--border-strong);
    background: var(--surface);
    color: var(--ink);
    font-family: var(--font-sans);
    font-size: 12.5px;
    padding: 5px 10px;
    border-radius: 7px;
    outline: none;
  }
  .search-input { width: 230px; }
  .select-input:focus, .search-input:focus {
    border-color: var(--revium);
    box-shadow: 0 0 0 2px rgba(37, 99, 235, 0.14);
  }

  /* Function list */
  .fn-table-scroll {
    max-height: 310px;
    overflow-y: auto;
    border-bottom: 1px solid var(--border);
  }
  .fn-table-scroll thead th {
    position: sticky;
    top: 0;
    z-index: 2;
  }
  .fn-row {
    cursor: pointer;
    transition: background 0.1s ease;
  }
  .fn-row:hover { background: #f8fafc; }
  .fn-row.selected {
    background: var(--revium-soft);
  }
  .fn-row.selected td:first-child {
    box-shadow: inset 3px 0 0 var(--revium);
  }

  /* Side-by-side code viewer */
  .compare-bar {
    padding: 12px 20px;
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }
  .compare-fn-title {
    font-size: 15px;
    font-weight: 700;
    font-family: var(--font-mono);
    color: var(--ink);
  }
  .code-split {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 0;
    background: var(--surface);
  }
  @media (max-width: 980px) {
    .code-split { grid-template-columns: 1fr; }
  }
  .code-pane {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }
  .code-pane:first-child {
    border-right: 1px solid var(--border);
  }
  @media (max-width: 980px) {
    .code-pane:first-child {
      border-right: none;
      border-bottom: 1px solid var(--border);
    }
  }
  .pane-head {
    padding: 10px 16px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    border-bottom: 1px solid var(--border);
  }
  .pane-head.revium {
    background: linear-gradient(to right, var(--revium-soft), #ffffff);
    border-top: 3px solid var(--revium);
  }
  .pane-head.ghidra {
    background: linear-gradient(to right, var(--ghidra-soft), #ffffff);
    border-top: 3px solid var(--ghidra);
  }
  .pane-title {
    font-weight: 700;
    font-size: 13px;
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .pane-meta {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    align-items: center;
    font-size: 11.5px;
    color: var(--ink-secondary);
  }
  .copy-btn {
    border: 1px solid var(--border-strong);
    background: var(--surface);
    color: var(--ink-secondary);
    font-size: 11.5px;
    font-weight: 600;
    padding: 3px 8px;
    border-radius: 6px;
    cursor: pointer;
  }
  .copy-btn:hover { color: var(--ink); border-color: var(--ink-muted); }

  .code-scroll {
    max-height: 520px;
    overflow: auto;
    background: #ffffff;
    padding: 10px 0;
    font-family: var(--font-mono);
    font-size: 12.2px;
    line-height: 1.55;
  }
  .code-line {
    display: flex;
    padding: 0 14px 0 0;
    white-space: pre;
  }
  .code-line:hover { background: #f8fafc; }
  .code-line.warn-line { background: #fffbeb; }
  .code-gutter {
    flex: 0 0 auto;
    min-width: 44px;
    padding: 0 10px 0 12px;
    text-align: right;
    color: #94a3b8;
    user-select: none;
    border-right: 1px solid #f1f5f9;
    margin-right: 12px;
  }
  .code-gutter.span-gutter {
    min-width: 96px;
    color: #2563eb;
    background: #f8fafc;
    font-size: 11.2px;
  }
  .code-text {
    flex: 1 1 auto;
    min-width: 0;
    color: #0f172a;
  }
  .empty-box {
    padding: 28px 20px;
    color: var(--ink-secondary);
    font-family: var(--font-sans);
    font-size: 13px;
  }
  .partial-callout {
    margin: 14px 16px;
    padding: 12px 14px;
    border-radius: 8px;
    background: var(--slate-soft);
    border: 1px solid var(--slate-border);
    font-family: var(--font-sans);
    font-size: 13px;
    color: var(--ink);
  }
  .partial-callout strong { display: block; margin-bottom: 4px; color: var(--ink); }
  .partial-callout code {
    font-family: var(--font-mono);
    font-size: 12px;
    background: #ffffff;
    padding: 2px 5px;
    border-radius: 4px;
    border: 1px solid var(--border);
  }

  /* Light-mode syntax highlighting */
  .tok-kw { color: #1d4ed8; font-weight: 600; }
  .tok-ty { color: #0369a1; }
  .tok-num { color: #b45309; }
  .tok-cmt { color: #64748b; font-style: italic; }
  .tok-warn { color: #b45309; font-weight: 600; }
  .tok-str { color: #047857; }
  .tok-hdr { color: #475569; font-weight: 600; }

  /* Methodology & Repro */
  .notes-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 16px;
  }
  @media (max-width: 960px) {
    .notes-grid { grid-template-columns: 1fr; }
  }
  .note-box {
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px 16px;
  }
  .note-box h4 {
    margin: 0 0 6px 0;
    font-size: 13.5px;
    color: var(--ink);
  }
  .note-box p {
    margin: 0;
    font-size: 12.8px;
    color: var(--ink-secondary);
  }
  pre.cmd-box {
    margin: 12px 0 0 0;
    padding: 10px 14px;
    background: #f8fafc;
    border: 1px solid var(--border);
    border-radius: 8px;
    font-family: var(--font-mono);
    font-size: 12px;
    color: var(--ink);
    overflow-x: auto;
  }
  .footer-meta {
    margin-top: 16px;
    font-size: 12px;
    color: var(--ink-muted);
    display: flex;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
  }
  #comparison p { line-height:1.55; margin:8px 0; }
  #comparison details { margin-top:8px; }
  #comparison summary { cursor:pointer; font-weight:600; color:var(--revium-dark); }
  #comparison button:disabled { opacity:.45; cursor:default; }
  .brand-kuna { color:#08725e; }
  .brand-ghidra { color:var(--ghidra-dark); }
  .brand-revium { color:var(--revium-dark); }
  .compare-facts, #compare-code { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); }
  .compare-facts { gap:14px; margin-bottom:10px; }
  .compare-facts > div { padding:12px 15px; background:var(--bg); border-radius:8px; color:var(--ink-secondary); font-size:13px; }
  .compare-facts b { display:block; font-size:22px; color:var(--ink); }
  #comparison .toolbar-group, #compare-choice, #comparison select { max-width:100%; min-width:0; }
  #compare-context { padding:10px 20px; background:var(--revium-soft); font-size:13px; }
  #compare-code > div { border-right:1px solid var(--border); min-width:0; }
  #compare-code .card-subtitle { padding:6px 12px; overflow-wrap:anywhere; }
  #compare-code .pane-head { border-top:3px solid currentColor; min-height:48px; }
  #compare-code pre { margin:0; padding:12px; min-height:152px; max-height:420px; overflow:auto; white-space:pre-wrap; overflow-wrap:anywhere; font:12px/1.55 var(--font-mono); }
  @media (max-width:920px) {
    .compare-facts, #compare-code { grid-template-columns:minmax(0,1fr); }
    .compare-facts { gap:5px; }
    .compare-facts b { display:inline; margin-right:8px; font-size:17px; }
    #compare-code pre { max-height:280px; }
  }
</style>
</head>
<body>
<div class="container">
  <header class="header" id="header"></header>
  <section class="card" id="comparison"></section>
  <section class="card" id="full-corpus" hidden>
    <div class="card-header">
      <div>
        <h2 class="card-title">Revium · All 840 reference starts</h2>
        <div class="card-subtitle">Stripped Lua and minigzip · Known addresses supplied independently of discovery · Revium history</div>
      </div>
      <label>Snapshot <select id="full-select"></select></label>
      <button class="copy-btn" id="full-download">Download CSV</button>
    </div>
    <div class="card-body" id="full-results"></div>
    <div class="card-body" id="full-diff" style="border-top:1px solid var(--border);" hidden></div>
  </section>
  <section class="kpi-grid" id="kpi-grid"></section>

  <section class="section-grid-2">
    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Milestone Decompiler Progression</h2>
          <div class="card-subtitle">Real-world stripped ELF64 coverage (32 Lua 5.4.7 + 32 minigzip = 64 functions)</div>
        </div>
      </div>
      <div class="card-body">
        <div class="chart-wrap" id="progression-chart"></div>
        <div class="chart-legend" id="chart-legend"></div>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Revium Snapshot History</h2>
          <div class="card-subtitle">Re-run after any milestone without re-running Ghidra</div>
        </div>
      </div>
      <div class="card-body flush">
        <div class="table-wrap" id="history-table"></div>
      </div>
    </div>
  </section>

  <section class="card" style="margin-top:20px;">
    <div class="card-header">
      <div>
        <h2 class="card-title">Historical sample · Discovery &amp; performance</h2>
        <div class="card-subtitle">Stripped Linux x86-64 GCC 13.3.0 -O2 binaries (cold startup + whole-image analysis, no binary execution)</div>
      </div>
    </div>
    <div class="card-body flush">
      <div class="table-wrap" id="discovery-table"></div>
    </div>
  </section>

  <section class="card">
    <div class="card-header">
      <div>
        <h2 class="card-title">Historical explorer · 64 entries and 32 compiler controls</h2>
        <div class="card-subtitle">Select any function (or use ↑ / ↓ arrows) to inspect Revium C-like vs Ghidra C output</div>
      </div>
      <div class="toolbar-group">
        <label style="font-size:12px;color:var(--ink-muted);font-weight:600;">Revium:</label>
        <select class="select-input" id="revium-select"></select>
        <label style="font-size:12px;color:var(--ink-muted);font-weight:600;margin-left:4px;">Baseline:</label>
        <select class="select-input" id="baseline-select"></select>
      </div>
    </div>

    <div class="toolbar">
      <div class="toolbar-group" id="corpus-tabs"></div>
      <div class="toolbar-group" id="status-tabs"></div>
      <div class="toolbar-group">
        <input class="search-input" id="search-input" type="search" placeholder="Search function, 0xVA, reason, code…">
      </div>
    </div>

    <div class="fn-table-scroll">
      <table>
        <thead>
          <tr>
            <th>Function</th>
            <th>Corpus</th>
            <th class="num">Size</th>
            <th>Revium Status</th>
            <th>Baseline Status</th>
            <th class="num">Lines (R / B)</th>
            <th class="num">Latency</th>
          </tr>
        </thead>
        <tbody id="fn-tbody"></tbody>
      </table>
    </div>

    <div class="compare-bar" id="compare-bar"></div>
    <div class="code-split" id="code-split"></div>
  </section>

  <section class="card">
    <div class="card-header">
      <div>
        <h2 class="card-title">Methodology, Fairness &amp; Reproducibility</h2>
        <div class="card-subtitle">Independent offline protocol aligned with docs/07-evaluation.md</div>
      </div>
    </div>
    <div class="card-body">
      <div class="notes-grid">
        <div class="note-box">
          <h4>What the counts mean</h4>
          <p>Revium Ready requires a flow and C-like output. Linked checks printed instruction addresses against the decoded listing. A partial reason can describe only the first attempt. Ghidra output includes on-demand creation and parent functions. Warnings and source links do not establish correctness.</p>
        </div>
        <div class="note-box">
          <h4>Development Corpus Scope</h4>
          <p>All numbers here measure the cached development corpus (<code>lua-5.4.7</code>, <code>zlib-1.3.1</code> <code>minigzip</code>, and 32 Linux x86-64 GCC/G++ R4.8/R4.9 compiler controls). The unseen R4.19 and R5.5 holdout corpora remain strictly sealed. Neither tool executes analyzed artifacts.</p>
        </div>
        <div class="note-box">
          <h4>Different timing and memory scopes</h4>
          <p>Revium sums median discovery times and 64 separate explain and pseudocode pairs. RSS covers discovery alone. Ghidra's pinned headless run includes import, auto-analysis and selected decompilation. These figures exclude the additional 776 probes and cannot establish a speed or memory advantage.</p>
        </div>
      </div>

      <pre class="cmd-box"># Record a new Revium snapshot and regenerate this report (without re-running Ghidra):
cargo build --locked --release -p revium-cli &amp;&amp; python3 evaluation/bench/run_revium.py --label my-milestone --bin target/release/revium</pre>

      <div class="table-wrap" style="margin-top:14px;" id="digests-table"></div>
      <div class="footer-meta" id="footer-meta"></div>
    </div>
  </section>
</div>

<script>
const BENCH_DATA = __BENCH_DATA__;

(function () {
  const esc = (s) => String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");

  const fmtMs = (ms) => {
    if (ms == null) return "—";
    if (ms >= 1000) return (ms / 1000).toFixed(2) + " s";
    return Number(ms).toFixed(1) + " ms";
  };

  const fmtMib = (m) => (m == null ? "—" : Number(m).toFixed(1) + " MiB");

  const histories = BENCH_DATA.history || [];
  const baselines = BENCH_DATA.baselines || [];
  if (!histories.length) {
    document.getElementById("header").innerHTML = "<div><h1>No Revium snapshots found</h1></div>";
    return;
  }

  let selectedReviumIdx = histories.length - 1;
  let selectedBaselineIdx = 0;
  let corpusFilter = "all";
  let statusFilter = "all";
  let searchQuery = "";
  let selectedFnId = null;

  const latestRevium = () => histories[histories.length - 1];
  const curRevium = () => histories[selectedReviumIdx] || latestRevium();
  const curBaseline = () => baselines[selectedBaselineIdx] || null;

  // Lightweight safe C syntax highlighter
  const KW_RE = /\b(if|else|while|for|do|return|break|continue|switch|case|default|goto|sizeof|const|volatile|static|extern|struct|union|enum|typedef|true|false)\b/g;
  const TY_RE = /\b(void|bool|char|short|int|long|unsigned|signed|float|double|uint8_t|uint16_t|uint32_t|uint64_t|int8_t|int16_t|int32_t|int64_t|size_t|uintptr_t|intptr_t|undefined|undefined1|undefined2|undefined4|undefined8|ulong|uint|ushort|uchar|byte|code|longlong|ulonglong)\b/g;
  const NUM_RE = /\b(0x[0-9a-fA-F]+u?l*|\d+u?l*)\b/g;

  function highlightC(line) {
    // Split off comments first so keywords inside comments aren't recolored
    const cmtIdx = line.indexOf("//");
    const blkIdx = line.indexOf("/*");
    let cut = -1;
    if (cmtIdx >= 0 && blkIdx >= 0) cut = Math.min(cmtIdx, blkIdx);
    else cut = Math.max(cmtIdx, blkIdx);

    const codePart = cut >= 0 ? line.slice(0, cut) : line;
    const cmtPart = cut >= 0 ? line.slice(cut) : "";

    let html = esc(codePart)
      .replace(NUM_RE, '<span class="tok-num">$1</span>')
      .replace(TY_RE, '<span class="tok-ty">$1</span>')
      .replace(KW_RE, '<span class="tok-kw">$1</span>');

    if (cmtPart) {
      const cls = cmtPart.includes("WARNING:") ? "tok-warn" : "tok-cmt";
      html += `<span class="${cls}">${esc(cmtPart)}</span>`;
    }
    return html;
  }

  __COMPARISON_JS__

  function renderHeader() {
    const rev = latestRevium();
    const base = baselines[0];
    const host = rev.host || {};
    document.getElementById("header").innerHTML = `
      <div class="header-left">
        <h1>
          Revium · Kuna · Ghidra
          <span class="pill pill-revium">${esc(rev.label)} · ${esc(rev.commit)}</span>
        </h1>
        <p class="header-sub">
          Independent offline reverse-engineering benchmark on stripped Linux x86-64 ELF64 binaries &amp; GCC/G++ compiler controls
        </p>
      </div>
      <div class="header-badges">
        ${base ? `<span class="pill pill-ghidra">Historical baseline · ${esc(base.display_name)}</span>` : ""}
        <span class="pill pill-slate">Development Corpus · R4.19 &amp; R5.5 Sealed</span>
        <span class="pill pill-slate pill-mono">${esc(host.os || "")} ${esc(host.arch || "")}</span>
      </div>
    `;
  }

  function renderFullCorpus() {
    const runs = histories.filter(h => h.full_corpus);
    if (!runs.length) return;
    document.getElementById("full-corpus").hidden = false;
    const select = document.getElementById("full-select");
    runs.forEach((run, i) => select.add(new Option(run.label, i)));
    select.selectedIndex = runs.length - 1;
    const table = groups => `<div class="table-wrap"><table>
      <thead><tr><th>Group</th><th class="num">Linked</th><th class="num">Rate</th><th class="num">Partial</th></tr></thead>
      <tbody>${Object.entries(groups).map(([name, g]) => {
        const rate = (100 * g.linked / g.total).toFixed(1);
        return `<tr><td>${esc(name)}</td><td class="num mono">${g.linked}/${g.total}</td>
          <td class="num"><strong>${rate}%</strong><div class="kpi-bar"><div class="kpi-bar-fill" style="width:${rate}%"></div></div></td>
          <td class="num mono">${g.partial}</td></tr>`;
      }).join("")}</tbody></table></div>`;
    select.onchange = () => {
      const run = runs[select.selectedIndex];
      const {rows, summary: s} = run.full_corpus;
      const a = s.all;
      document.getElementById("full-results").innerHTML = `
        <div class="section-grid-2">
          ${table({"All reference starts": a, Lua: s.images.lua, minigzip: s.images.minigzip,
                    "Historical sample": s.selected, "Outside sample": s.remaining, "Over 256 bytes": s.over_256})}
          ${table(Object.fromEntries(Object.entries(s.sizes).map(([k, g]) => [k + " bytes", g])))}
        </div>
        <p>Linked output checks printed addresses against the listing. <strong>${a.linked_with_unverified_internal_abi} of ${a.linked}</strong> linked functions include an unverified internal ABI call. Semantic correctness requires separate checks.</p>
        <details><summary>Reported partial reasons (${a.partial}) · Unlinked ${a.unlinked} · Errors ${a.error} · Timeouts ${a.timeout}</summary>
        <p class="card-subtitle">First reported failure only. Later analysis attempts can stop for different reasons.</p>
        <ul>${Object.entries(s.partial_reasons).map(([reason, count]) => `<li>${count} · ${esc(reason)}</li>`).join("")}</ul></details>${renderDiagnosticsSummary(s.diagnostics_summary)}`;
      document.getElementById("full-download").onclick = () => {
        const columns = Object.keys(rows[0]);
        const quote = v => {
          const text = (v !== null && typeof v === "object") ? JSON.stringify(v) : String(v ?? "");
          return '"' + text.replace(/^([\s]*[=+@-])/, "'$1").replace(/"/g, '""') + '"';
        };
        const lines = [columns.join(","), ...rows.map(row => columns.map(k => quote(row[k])).join(","))];
        const link = document.createElement("a");
        link.href = URL.createObjectURL(new Blob([lines.join("\r\n")], {type: "text/csv;charset=utf-8"}));
        link.download = "revium-" + run.label + "-840.csv";
        link.click();
        setTimeout(() => URL.revokeObjectURL(link.href), 1000);
      };
    };
    select.onchange();
    renderFullDiff();
  }

  function renderDiagnosticsSummary(ds) {
    if (!ds) return "";
    const listItems = obj => Object.entries(obj || {}).map(([k, v]) => `<li>${v} · ${esc(k)}</li>`).join("");
    return `
      <details><summary>Structured diagnostics (${ds.rows_with_diagnostics} rows · ABI site present ${ds.abi_site_present} / missing ${ds.abi_site_missing})</summary>
        <div class="section-grid-2" style="margin-top:8px;">
          <div>
            <strong>Resolved by</strong><ul>${listItems(ds.resolved_by)}</ul>
            <strong>First attempt reasons</strong><ul>${listItems(ds.first_reasons)}</ul>
          </div>
          <div>
            <strong>Summary bridge reasons</strong><ul>${listItems(ds.summary_reasons)}</ul>
            <strong>ABI call reasons</strong><ul>${listItems(ds.abi_reasons)}</ul>
          </div>
        </div>
      </details>`;
  }

  function renderFullDiff() {
    const diff = BENCH_DATA.latest_diff;
    const container = document.getElementById("full-diff");
    if (!diff || !container) return;
    container.hidden = false;
    const fmtDelta = n => n > 0 ? "+" + n : String(n);
    const bucketRows = obj => Object.entries(obj).map(([k, b]) => `
      <tr>
        <td>${esc(k)}</td>
        <td class="num mono">${b.before_linked}</td>
        <td class="num mono">${b.after_linked}</td>
        <td class="num mono"><strong>${fmtDelta(b.net_delta)}</strong></td>
        <td class="num mono">+${b.gained} / -${b.lost}</td>
        <td class="num mono">${b.other_transitions}</td>
      </tr>`).join("");
    const diffTable = (label, obj) => `<div class="table-wrap"><table>
      <thead><tr><th>${esc(label)}</th><th class="num">Before</th><th class="num">After</th><th class="num">Net</th><th class="num">+ / -</th><th class="num">Other</th></tr></thead>
      <tbody>${bucketRows(obj)}</tbody></table></div>`;
    const listRows = (items, renderDetail) => items.map(it => `
      <tr>
        <td class="mono">${esc(it.image)}:${esc(it.va)}</td>
        <td><strong>${esc(it.name)}</strong>${it.selected ? ' <span class="pill pill-slate">sample</span>' : ""}</td>
        <td class="num mono">${it.size} B</td>
        <td>${renderDetail(it)}</td>
      </tr>`).join("");
    container.innerHTML = `
      <h3 class="card-title" style="margin:0 0 6px 0;">Per-address link diff · ${esc(diff.before_label || "before")} → ${esc(diff.after_label || "after")}</h3>
      <p class="card-subtitle" style="margin:0 0 12px 0;">
        Linked: <strong>${diff.before_linked}/${diff.total} → ${diff.after_linked}/${diff.total}</strong>
        (net <strong>${fmtDelta(diff.net_delta)}</strong>, +${diff.gained_links.length} gained, -${diff.lost_links.length} lost,
        ${diff.other_transitions.length} other transitions · sample +${diff.selected_gained}/-${diff.selected_lost} ·
        unchanged ${diff.unchanged_linked} linked / ${diff.unchanged_non_linked} non-linked)
      </p>
      <div class="section-grid-2">
        ${diffTable("Image", diff.by_image)}
        ${diffTable("Size band (bytes)", diff.by_size_band)}
      </div>
      ${diff.gained_links.length ? `<details><summary>Gained links (${diff.gained_links.length})</summary>
        <div class="table-wrap"><table><thead><tr><th>Address</th><th>Symbol</th><th class="num">Size</th><th>Transition</th></tr></thead>
        <tbody>${listRows(diff.gained_links, it => `${esc(it.before_status)} → linked${it.after_resolved_by ? " (" + esc(it.after_resolved_by) + ")" : ""}`)}</tbody></table></div></details>` : ""}
      ${diff.lost_links.length ? `<details open><summary>Lost links (${diff.lost_links.length})</summary>
        <div class="table-wrap"><table><thead><tr><th>Address</th><th>Symbol</th><th class="num">Size</th><th>Transition</th></tr></thead>
        <tbody>${listRows(diff.lost_links, it => `linked → ${esc(it.after_status)}${it.after_abi_reason ? " · " + esc(it.after_abi_reason) : (it.after_reason ? " · " + esc(it.after_reason) : "")}${it.after_abi_site ? " @ " + esc(it.after_abi_site) : ""}`)}</tbody></table></div></details>` : ""}
      ${diff.other_transitions.length ? `<details><summary>Other status transitions (${diff.other_transitions.length})</summary>
        <div class="table-wrap"><table><thead><tr><th>Address</th><th>Symbol</th><th class="num">Size</th><th>Transition</th></tr></thead>
        <tbody>${listRows(diff.other_transitions, it => `${esc(it.before_status)} → ${esc(it.after_status)}`)}</tbody></table></div></details>` : ""}
    `;
  }

  function renderKpis() {
    const rev = latestRevium();
    const first = histories[0];
    const base = baselines[0];
    const rs = rev.summary;
    const bs = base ? base.summary : null;

    const deltaReady = rs.real_ready - first.summary.real_ready;
    const deltaBadge = histories.length > 1 && deltaReady !== 0
      ? `<span class="kpi-delta">${deltaReady > 0 ? "+" : ""}${deltaReady} vs ${esc(first.label)}</span>`
      : "";

    const revRealFnMs = Object.values(rev.functions || {})
      .filter((f) => f.corpus === "lua" || f.corpus === "minigzip")
      .reduce((acc, f) => acc + (Number(f.latency_ms) || 0), 0);
    const revEndToEndMs = (Number(rs.real_cold_wall_ms_total) || 0) + revRealFnMs;

    document.getElementById("kpi-grid").innerHTML = `
      <div class="kpi-card">
        <div class="kpi-label">Historical sample · Ready</div>
        <div class="kpi-main">
          <span class="kpi-value revium">${rs.real_ready} / ${rs.real_total}</span>
          ${deltaBadge}
        </div>
        <div class="kpi-bar"><div class="kpi-bar-fill" style="width:${rs.real_pct}%"></div></div>
        <div class="kpi-compare">
          <span>Revium <strong>${rs.real_pct}%</strong> (Lua ${rs.lua_ready}/32 · gz ${rs.minigzip_ready}/32)</span>
          ${bs ? `<span>Ghidra <strong>${bs.real_ready}/${bs.real_total}</strong></span>` : ""}
        </div>
      </div>

      <div class="kpi-card">
        <div class="kpi-label">Function Discovery Recall</div>
        <div class="kpi-main">
          <span class="kpi-value">${rs.discovery_recall_pct.toFixed(1)}%</span>
          <span class="pill pill-ok" style="font-size:11px;padding:1px 6px;">${rs.discovery_spurious} spurious</span>
        </div>
        <div class="kpi-compare">
          <span>Revium <strong>${rs.discovery_matches}/${rs.discovery_reference}</strong></span>
          ${bs ? `<span>Ghidra <strong>${bs.discovery_matches}/${bs.discovery_reference}</strong> (${bs.discovery_spurious} spur.)</span>` : ""}
        </div>
      </div>

      <div class="kpi-card">
        <div class="kpi-label">Discovery + 64 probes</div>
        <div class="kpi-main">
          <span class="kpi-value">${fmtMs(revEndToEndMs)}</span>
        </div>
        <div class="kpi-compare">
          <span>Revium CLI · summed times</span>
        </div>
      </div>

      <div class="kpi-card">
        <div class="kpi-label">Discovery peak RSS</div>
        <div class="kpi-main">
          <span class="kpi-value">${fmtMib(rs.real_peak_rss_mib_max)}</span>
        </div>
        <div class="kpi-compare">
          <span>Revium CLI · functions only</span>
        </div>
      </div>

      <div class="kpi-card">
        <div class="kpi-label">Compiler controls · SSA</div>
        <div class="kpi-main">
          <span class="kpi-value" style="color:var(--ok);">${rs.controls_ssa_correct} / ${rs.controls_total}</span>
          <span class="pill pill-ok" style="font-size:11px;padding:1px 6px;">${rs.controls_ssa_incorrect} wrong</span>
        </div>
        <div class="kpi-compare">
          <span>C-like <strong>${rs.controls_c_correct}/${rs.controls_total}</strong> · ${rs.controls_c_incorrect} wrong</span>
        </div>
      </div>
    `;
  }

  function renderProgressionChart() {
    const W = 620, H = 250;
    const padL = 44, padR = 24, padT = 26, padB = 46;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const maxVal = 64;

    const yOf = (v) => padT + plotH - (v / maxVal) * plotH;
    let svg = `<svg viewBox="0 0 ${W} ${H}" width="100%" height="250" role="img" aria-label="Revium milestone coverage progression">`;

    // Horizontal gridlines
    for (const tick of [0, 16, 32, 48, 64]) {
      const y = yOf(tick);
      svg += `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="#e2e8f0" stroke-width="1"/>`;
      svg += `<text x="${padL - 8}" y="${y + 4}" text-anchor="end" fill="#64748b" font-size="11" font-family="var(--font-mono)">${tick}</text>`;
    }

    // Baseline horizontal reference lines
    const baseColors = ["#d97706", "#7c3aed", "#059669"];
    baselines.forEach((b, idx) => {
      const val = b.summary.real_ready;
      const y = yOf(val);
      const col = baseColors[idx % baseColors.length];
      svg += `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="${col}" stroke-width="2" stroke-dasharray="6,4"/>`;
      svg += `<rect x="${W - padR - 148}" y="${y - 19}" width="148" height="17" rx="4" fill="#fffbeb" stroke="#fde68a"/>`;
      svg += `<text x="${W - padR - 6}" y="${y - 7}" text-anchor="end" fill="${col}" font-size="11" font-weight="600">${esc(b.display_name)}: ${val}/64</text>`;
    });

    // Stacked bars for each Revium snapshot (Lua bottom + minigzip top)
    const n = histories.length;
    const slotW = plotW / Math.max(n, 1);
    const barW = Math.min(58, Math.max(26, slotW * 0.44));

    histories.forEach((h, i) => {
      const cx = padL + slotW * (i + 0.5);
      const x = cx - barW / 2;
      const lua = h.summary.lua_ready;
      const gz = h.summary.minigzip_ready;
      const tot = h.summary.real_ready;

      const yTot = yOf(tot);
      const yLua = yOf(lua);
      const yBase = yOf(0);
      const hLua = Math.max(0, yBase - yLua);
      const hGz = Math.max(0, yLua - yTot);

      // Lua bar
      if (hLua > 0) {
        svg += `<rect x="${x}" y="${yLua}" width="${barW}" height="${hLua}" fill="#2563eb" rx="${hGz === 0 ? 4 : 0}"/>`;
      }
      // minigzip bar stacked on top
      if (hGz > 0) {
        svg += `<rect x="${x}" y="${yTot}" width="${barW}" height="${hGz}" fill="#0ea5e9" rx="4"/>`;
        if (hLua > 0) {
          // flatten bottom corners of upper segment
          svg += `<rect x="${x}" y="${yLua - 3}" width="${barW}" height="3" fill="#0ea5e9"/>`;
        }
      }
      // Total label above bar
      svg += `<text x="${cx}" y="${Math.max(14, yTot - 6)}" text-anchor="middle" fill="#0f172a" font-size="12" font-weight="700">${tot}/64 (${h.summary.real_pct}%)</text>`;

      // X-axis label
      svg += `<text x="${cx}" y="${H - 22}" text-anchor="middle" fill="#0f172a" font-size="11.5" font-weight="600">${esc(h.label)}</text>`;
      svg += `<text x="${cx}" y="${H - 8}" text-anchor="middle" fill="#64748b" font-size="10.5" font-family="var(--font-mono)">${esc(h.commit)}</text>`;
    });

    svg += `</svg>`;
    document.getElementById("progression-chart").innerHTML = svg;

    document.getElementById("chart-legend").innerHTML = `
      <span class="legend-item"><span class="swatch" style="background:#2563eb;"></span>Lua 5.4.7 Ready (/32)</span>
      <span class="legend-item"><span class="swatch" style="background:#0ea5e9;"></span>minigzip Ready (/32)</span>
      ${baselines.map((b) => `<span class="legend-item"><span class="swatch-line"></span>${esc(b.display_name)} Reference</span>`).join("")}
    `;
  }

  function renderHistoryTable() {
    let rows = histories.map((h) => {
      const s = h.summary;
      return `
        <tr>
          <td><strong>${esc(h.label)}</strong> <span class="mono" style="color:var(--ink-muted);">${esc(h.commit)}</span></td>
          <td class="num mono">${s.lua_ready}/32</td>
          <td class="num mono">${s.minigzip_ready}/32</td>
          <td class="num"><strong>${s.real_ready}/64</strong> <span style="color:var(--ink-muted);">(${s.real_pct}%)</span></td>
          <td class="num mono">${h.full_corpus ? h.full_corpus.summary.all.linked + "/840" : "—"}</td>
          <td class="num mono">${s.controls_ssa_correct}/${s.controls_total} <span style="color:var(--ok);">(${s.controls_ssa_incorrect}w)</span></td>
          <td class="num mono">${s.discovery_recall_pct.toFixed(1)}%</td>
          <td class="num mono">${fmtMs(s.real_cold_wall_ms_total)}</td>
        </tr>
      `;
    }).join("");

    document.getElementById("history-table").innerHTML = `
      <table>
        <thead>
          <tr>
            <th>Milestone</th>
            <th class="num">Lua</th>
            <th class="num">minigzip</th>
            <th class="num">Sample Ready</th>
            <th class="num">All linked</th>
            <th class="num">Controls SSA</th>
            <th class="num">Recall</th>
            <th class="num">Wall Time</th>
          </tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>
    `;
  }

  function renderDiscoveryTable() {
    const rev = latestRevium();
    const rows = [];
    for (const target of ["lua", "minigzip"]) {
      const rw = rev.whole_image[target];
      const rd = rw.discovery;
      rows.push(`
        <tr>
          <td><strong>${esc(target)}</strong></td>
          <td><span class="pill pill-revium">Revium (${esc(rev.label)})</span></td>
          <td class="num mono">${rd.reference}</td>
          <td class="num mono">${rd.found}</td>
          <td class="num mono"><strong>${rd.matches}</strong> (${rd.recall_pct.toFixed(2)}%)</td>
          <td class="num mono">${rd.misses}</td>
          <td class="num mono">${rd.spurious}</td>
          <td class="num mono">${rd.unknown_stubs}</td>
          <td class="num mono"><strong>${fmtMs(rw.cold_wall_ms)}</strong></td>
          <td class="num mono">${fmtMib(rw.peak_rss_mib)}</td>
          <td class="num mono">${fmtMs(rw.explain_median_ms)}</td>
        </tr>
      `);
      for (const b of baselines) {
        const bw = b.whole_image[target];
        const bd = bw.discovery;
        rows.push(`
          <tr>
            <td style="color:var(--ink-muted);">${esc(target)}</td>
            <td><span class="pill pill-ghidra">${esc(b.display_name)}</span></td>
            <td class="num mono">${bd.reference}</td>
            <td class="num mono">${bd.found}</td>
            <td class="num mono"><strong>${bd.matches}</strong> (${bd.recall_pct.toFixed(2)}%)</td>
            <td class="num mono">${bd.misses}</td>
            <td class="num mono">${bd.spurious}</td>
            <td class="num mono">${bd.unknown_stubs}</td>
            <td class="num mono">${fmtMs(bw.cold_wall_ms)}</td>
            <td class="num mono">${fmtMib(bw.peak_rss_mib)}</td>
            <td class="num mono">${fmtMs(bw.decompile_median_ms)}</td>
          </tr>
        `);
      }
    }

    document.getElementById("discovery-table").innerHTML = `
      <table>
        <thead>
          <tr>
            <th>Binary</th>
            <th>Tool</th>
            <th class="num">Ref Fns</th>
            <th class="num">Found</th>
            <th class="num">Exact Matches (Recall)</th>
            <th class="num">Missed</th>
            <th class="num">Spurious</th>
            <th class="num">Stubs</th>
            <th class="num">Cold Wall</th>
            <th class="num">Peak RSS</th>
            <th class="num">Fn Median</th>
          </tr>
        </thead>
        <tbody>${rows.join("")}</tbody>
      </table>
    `;
  }

  function populateSelectors() {
    const rSel = document.getElementById("revium-select");
    rSel.innerHTML = histories.map((h, i) =>
      `<option value="${i}" ${i === selectedReviumIdx ? "selected" : ""}>${esc(h.label)} (${esc(h.commit)})</option>`
    ).join("");
    rSel.onchange = () => {
      selectedReviumIdx = Number(rSel.value);
      renderExplorer();
    };

    const bSel = document.getElementById("baseline-select");
    bSel.innerHTML = baselines.map((b, i) =>
      `<option value="${i}" ${i === selectedBaselineIdx ? "selected" : ""}>${esc(b.display_name)}</option>`
    ).join("");
    bSel.onchange = () => {
      selectedBaselineIdx = Number(bSel.value);
      renderExplorer();
    };
  }

  function getCombinedFunctions() {
    const rev = curRevium();
    const base = curBaseline();
    const list = [];
    for (const [id, rfn] of Object.entries(rev.functions || {})) {
      const bfn = base && base.functions ? base.functions[id] : null;
      list.push({ id, r: rfn, b: bfn });
    }
    return list;
  }

  function filterFunctions(all) {
    const q = searchQuery.trim().toLowerCase();
    return all.filter(({ r, b }) => {
      if (corpusFilter !== "all" && r.corpus !== corpusFilter) return false;
      const rOk = !!r.ready;
      const bOk = !!(b && b.ready);
      if (statusFilter === "both_ready" && !(rOk && bOk)) return false;
      if (statusFilter === "baseline_only" && !(!rOk && bOk)) return false;
      if (statusFilter === "revium_only" && !(rOk && !bOk)) return false;
      if (statusFilter === "warnings" && !(b && (b.warning_count || 0) > 0)) return false;
      if (statusFilter === "provenance" && !(r.call_provenances && r.call_provenances.length > 0)) return false;
      if (q) {
        const hay = [
          r.name, r.display_name, r.va_hex, r.corpus,
          r.partial_reason || "", r.code || "",
          b ? (b.tool_name || "") : "", b ? (b.code || "") : ""
        ].join(" ").toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function renderFilterTabs(all) {
    const counts = { all: all.length, lua: 0, minigzip: 0, controls: 0 };
    for (const { r } of all) counts[r.corpus] = (counts[r.corpus] || 0) + 1;

    const corpusBtns = [
      ["all", `All (${counts.all})`],
      ["lua", `Lua 5.4.7 (${counts.lua})`],
      ["minigzip", `minigzip (${counts.minigzip})`],
      ["controls", `Controls (${counts.controls})`],
    ];
    document.getElementById("corpus-tabs").innerHTML = corpusBtns.map(([k, lbl]) =>
      `<button class="tab-btn ${corpusFilter === k ? "active" : ""}" data-corpus="${k}">${lbl}</button>`
    ).join("");
    document.querySelectorAll("[data-corpus]").forEach((btn) => {
      btn.onclick = () => { corpusFilter = btn.dataset.corpus; renderExplorer(); };
    });

    const statusBtns = [
      ["all", "All Statuses"],
      ["both_ready", "Both Ready"],
      ["baseline_only", "Ghidra Only"],
      ["revium_only", "Revium Only"],
      ["warnings", "Ghidra Warnings"],
      ["provenance", "CallProvenance"],
    ];
    document.getElementById("status-tabs").innerHTML = statusBtns.map(([k, lbl]) =>
      `<button class="tab-btn ${statusFilter === k ? "active" : ""}" data-status="${k}">${lbl}</button>`
    ).join("");
    document.querySelectorAll("[data-status]").forEach((btn) => {
      btn.onclick = () => { statusFilter = btn.dataset.status; renderExplorer(); };
    });
  }

  function renderReviumCodeHtml(r) {
    if (!r.ready) {
      return `
        <div class="partial-callout">
          <strong>Analysis · ${esc(r.status)}</strong>
          <div>Reason: <code>${esc(r.partial_reason || r.error || "outside verified subset")}</code></div>
          <div style="margin-top:6px;color:var(--ink-secondary);">
            Modeled <strong>${r.modeled} / ${r.decoded}</strong> decoded instructions. Revium declines to emit unverified C pseudocode when any control-flow or memory effect is unmodeled.
          </div>
        </div>
        ${r.code ? `<div class="code-scroll" style="border-top:1px solid var(--border);">${r.code.split("\n").map((ln, i) => `
          <div class="code-line"><span class="code-gutter">${i + 1}</span><span class="code-text">${esc(ln)}</span></div>
        `).join("")}</div>` : ""}
      `;
    }
    const lines = (r.code || "").split("\n");
    const html = lines.map((ln) => {
      const m = ln.match(/^(0x[0-9a-f]+(?:,\s*0x[0-9a-f]+)*)\s+(.*)$/);
      if (m) {
        return `<div class="code-line"><span class="code-gutter span-gutter" title="Exact source instruction VA span">${esc(m[1])}</span><span class="code-text">${highlightC(m[2])}</span></div>`;
      }
      return `<div class="code-line"><span class="code-gutter span-gutter"></span><span class="code-text"><span class="tok-hdr">${esc(ln)}</span></span></div>`;
    }).join("");
    return `<div class="code-scroll">${html}</div>`;
  }

  function renderBaselineCodeHtml(b) {
    if (!b) {
      return `<div class="empty-box">No baseline data loaded.</div>`;
    }
    if (!b.ready) {
      return `
        <div class="partial-callout">
          <strong>Baseline status: ${esc(b.status)}</strong>
          <div>${esc(b.error || "Function was not decompiled at this entry address.")}</div>
          ${b.containing_va ? `<div style="margin-top:4px;">Containing function VA: <code>${esc(b.containing_va)}</code></div>` : ""}
        </div>
      `;
    }
    const lines = (b.code || "").split("\n");
    const banner = b.status === "merged_into_parent"
      ? `<div class="partial-callout" style="margin:10px 14px 4px;background:#fffbeb;border-color:#fde68a;"><strong>Merged Cold/Split Fragment</strong><div>${esc(b.error || ("Included inside parent function " + b.containing_va))} — showing parent decompilation below.</div></div>`
      : (b.created_on_demand
          ? `<div class="partial-callout" style="margin:10px 14px 4px;background:#f8fafc;border-color:#e2e8f0;"><strong>Created On-Demand at <code>--start ${esc(b.va_hex)}</code></strong><div>Ghidra auto-analysis did not discover this function automatically; it was disassembled &amp; created at the requested VA for fair decompiler comparison.</div></div>`
          : "");
    const html = lines.map((ln, idx) => {
      const isWarn = ln.includes("WARNING:");
      return `<div class="code-line ${isWarn ? "warn-line" : ""}"><span class="code-gutter">${idx + 1}</span><span class="code-text">${highlightC(ln)}</span></div>`;
    }).join("");
    return `${banner}<div class="code-scroll">${html}</div>`;
  }

  let currentVisible = [];

  function renderCodeComparison(item) {
    const bar = document.getElementById("compare-bar");
    const split = document.getElementById("code-split");
    if (!item) {
      bar.innerHTML = `<div style="color:var(--ink-muted);">No functions match the current filters.</div>`;
      split.innerHTML = "";
      return;
    }
    const { r, b } = item;
    const rev = curRevium();
    const base = curBaseline();

    const ssaPill = r.ssa_status
      ? (r.ssa_status === "correct"
          ? `<span class="pill pill-ok">SSA Verified (${r.ssa_vectors} vectors · 0 wrong)</span>`
          : `<span class="pill pill-slate">SSA: ${esc(r.ssa_status)}</span>`)
      : "";

    const provPills = (r.call_provenances || []).map((p) =>
      `<span class="pill pill-revium pill-mono">${esc(p)}</span>`
    ).join(" ");

    bar.innerHTML = `
      <div>
        <span class="compare-fn-title">${esc(r.display_name || r.name)}</span>
        <span class="pill pill-slate pill-mono" style="margin-left:8px;">${esc(r.va_hex)}</span>
        <span class="pill pill-slate" style="margin-left:4px;">${esc(r.corpus)} · ${r.size} B</span>
      </div>
      <div class="toolbar-group">
        ${ssaPill}
        ${provPills}
      </div>
    `;

    const rMeta = [
      r.ready ? `<span class="pill pill-ok">Ready</span>` : `<span class="pill pill-slate">Partial</span>`,
      `<span>${r.modeled}/${r.decoded} inst</span>`,
      r.ready && r.all_spans_linked ? `<span class="pill pill-ok" style="font-size:11px;padding:1px 6px;">100% span-linked</span>` : "",
      `<span class="mono">${fmtMs(r.explain_ms)}</span>`,
    ].filter(Boolean).join(" ");

    const bMeta = b ? [
      b.ready
        ? (b.status === "merged_into_parent"
            ? `<span class="pill pill-slate">Merged (${esc(b.containing_va)})</span>`
            : `<span class="pill pill-ghidra">Decompiled</span>`)
        : `<span class="pill pill-danger">${esc(b.status)}</span>`,
      b.created_on_demand ? `<span class="pill pill-slate" style="font-size:11px;padding:1px 6px;">created at --start</span>` : "",
      b.tool_name ? `<span class="mono">${esc(b.tool_name)}</span>` : "",
      (b.warning_count || 0) > 0 ? `<span class="pill pill-danger" style="font-size:11px;padding:1px 6px;">${b.warning_count} warning${b.warning_count > 1 ? "s" : ""}</span>` : "",
      b.goto_count > 0 ? `<span class="pill pill-slate" style="font-size:11px;padding:1px 6px;">${b.goto_count} goto</span>` : "",
      `<span class="mono">${fmtMs(b.latency_ms)}</span>`,
    ].filter(Boolean).join(" ") : "";

    split.innerHTML = `
      <div class="code-pane">
        <div class="pane-head revium">
          <div class="pane-title">Revium C-like (${esc(rev.label)})</div>
          <div class="pane-meta">
            ${rMeta}
            <button class="copy-btn" id="copy-revium">Copy</button>
          </div>
        </div>
        ${renderReviumCodeHtml(r)}
      </div>
      <div class="code-pane">
        <div class="pane-head ghidra">
          <div class="pane-title">${base ? esc(base.display_name) : "Baseline"} C</div>
          <div class="pane-meta">
            ${bMeta}
            <button class="copy-btn" id="copy-baseline">Copy</button>
          </div>
        </div>
        ${renderBaselineCodeHtml(b)}
      </div>
    `;

    const copyText = (btnId, text) => {
      const el = document.getElementById(btnId);
      if (!el) return;
      el.onclick = () => {
        if (navigator.clipboard && text) {
          navigator.clipboard.writeText(text).then(() => {
            el.textContent = "Copied";
            setTimeout(() => { el.textContent = "Copy"; }, 1100);
          });
        }
      };
    };
    copyText("copy-revium", r.code || "");
    copyText("copy-baseline", b ? (b.code || "") : "");
  }

  function renderExplorer() {
    const all = getCombinedFunctions();
    renderFilterTabs(all);
    const visible = filterFunctions(all);
    currentVisible = visible;

    if (!visible.some((x) => x.id === selectedFnId)) {
      selectedFnId = visible.length ? visible[0].id : null;
    }

    const tbody = document.getElementById("fn-tbody");
    tbody.innerHTML = visible.map(({ id, r, b }) => {
      const rBadge = r.ready
        ? `<span class="pill pill-ok">Ready</span> <span style="color:var(--ink-muted);font-size:11.5px;">${r.modeled}/${r.decoded}</span>`
        : `<span class="pill pill-slate">${esc(r.status)}</span> <span style="color:var(--ink-muted);font-size:11.5px;" title="${esc(r.partial_reason || "")}">${esc((r.partial_reason || "").slice(0, 34))}</span>`;

      const bBadge = !b ? "—" : (b.ready
        ? `<span class="pill pill-ghidra">Ready</span>${b.warning_count ? ` <span class="pill pill-danger" style="font-size:11px;padding:1px 5px;">${b.warning_count}w</span>` : ""}`
        : `<span class="pill pill-danger">${esc(b.status)}</span>`);

      const linesStr = `${r.ready ? r.line_count : "—"} / ${b && b.ready ? b.line_count : "—"}`;
      const latStr = `${fmtMs(r.explain_ms)} / ${b ? fmtMs(b.latency_ms) : "—"}`;
      const selCls = id === selectedFnId ? "selected" : "";
      return `
        <tr class="fn-row ${selCls}" data-fn-id="${esc(id)}">
          <td><strong>${esc(r.display_name || r.name)}</strong> <span class="mono" style="color:var(--ink-muted);">${esc(r.va_hex)}</span></td>
          <td><span class="pill pill-slate" style="font-size:11px;">${esc(r.corpus)}</span></td>
          <td class="num mono">${r.size} B</td>
          <td>${rBadge}</td>
          <td>${bBadge}</td>
          <td class="num mono">${linesStr}</td>
          <td class="num mono">${latStr}</td>
        </tr>
      `;
    }).join("");

    tbody.querySelectorAll(".fn-row").forEach((tr) => {
      tr.onclick = () => {
        selectedFnId = tr.dataset.fnId;
        tbody.querySelectorAll(".fn-row.selected").forEach((x) => x.classList.remove("selected"));
        tr.classList.add("selected");
        const found = currentVisible.find((x) => x.id === selectedFnId);
        renderCodeComparison(found);
      };
    });

    const selectedItem = visible.find((x) => x.id === selectedFnId) || null;
    renderCodeComparison(selectedItem);
  }

  function renderDigestsAndFooter() {
    const rev = latestRevium();
    const base = baselines[0];
    const rows = [
      ["lua (stripped ELF64)", rev.whole_image.lua.size_bytes + " B", rev.whole_image.lua.sha256],
      ["minigzip (stripped ELF64)", rev.whole_image.minigzip.size_bytes + " B", rev.whole_image.minigzip.sha256],
      [`Revium CLI (${rev.label})`, rev.binary_path, rev.binary_sha256],
    ];
    if (base && base.controls_artifacts) {
      for (const c of base.controls_artifacts) {
        rows.push([`controls/${c.artifact}`, "R4.8/R4.9 GCC/G++ .so", c.sha256]);
      }
    }
    document.getElementById("digests-table").innerHTML = `
      <table>
        <thead><tr><th>Artifact</th><th>Info</th><th>SHA-256 Digest</th></tr></thead>
        <tbody>
          ${rows.map(([n, info, sha]) => `
            <tr><td><strong>${esc(n)}</strong></td><td style="color:var(--ink-secondary);">${esc(info)}</td><td class="mono" style="font-size:11.5px;">${esc(sha)}</td></tr>
          `).join("")}
        </tbody>
      </table>
    `;
    document.getElementById("footer-meta").innerHTML = `
      <span>Generated offline: ${esc(BENCH_DATA.generated_at)}</span>
      <span>100% local HTML · Zero external requests · Apache-2.0</span>
    `;
  }

  // Keyboard navigation for explorer
  document.addEventListener("keydown", (ev) => {
    if (document.activeElement && ["INPUT", "SELECT", "TEXTAREA"].includes(document.activeElement.tagName)) return;
    if (!currentVisible.length) return;
    if (ev.key !== "ArrowDown" && ev.key !== "ArrowUp") return;
    ev.preventDefault();
    const idx = currentVisible.findIndex((x) => x.id === selectedFnId);
    const nextIdx = ev.key === "ArrowDown"
      ? Math.min(currentVisible.length - 1, idx + 1)
      : Math.max(0, idx - 1);
    if (nextIdx !== idx) {
      selectedFnId = currentVisible[nextIdx].id;
      renderExplorer();
      const selRow = document.querySelector(`.fn-row.selected`);
      if (selRow) selRow.scrollIntoView({ block: "nearest" });
    }
  });

  document.getElementById("search-input").addEventListener("input", (ev) => {
    searchQuery = ev.target.value;
    renderExplorer();
  });

  renderHeader();
  renderComparison();
  renderFullCorpus();
  renderKpis();
  renderProgressionChart();
  renderHistoryTable();
  renderDiscoveryTable();
  populateSelectors();
  renderExplorer();
  renderDigestsAndFooter();
})();
</script>
</body>
</html>
"""


def generate(output_path: Path = REPORT_PATH) -> Path:
    baselines = []
    if BASELINES_DIR.exists():
        for p in sorted(BASELINES_DIR.glob("*.json")):
            baselines.append(json.loads(p.read_text(encoding="utf-8")))

    history = []
    if HISTORY_DIR.exists():
        for p in sorted(HISTORY_DIR.glob("*.json")):
            snapshot = json.loads(p.read_text(encoding="utf-8"))
            validate_snapshot(snapshot)
            history.append(snapshot)

    comparison = json.loads(COMPARISON.read_text(encoding="utf-8"))
    snapshot = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    if summary(comparison, snapshot) != comparison["summary"]:
        raise ValueError("Comparison summary is stale")
    v2_history = [h for h in history if h.get("schema_version", 1) >= 2 and h.get("full_corpus")]
    latest_diff = diff_sweeps(v2_history[-2], v2_history[-1]) if len(v2_history) >= 2 else None
    payload = {
        "comparison": comparison,
        "notices": COMPARISON.with_name("CORPUS-NOTICES.txt").read_text(encoding="utf-8"),
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "baselines": baselines,
        "history": history,
        "latest_diff": latest_diff,
    }
    # Escape </ so embedded JSON can never close the inline <script> block.
    json_blob = json.dumps(payload, separators=(",", ":")).replace("</", "<\\/")
    script = COMPARISON.with_suffix(".js").read_text(encoding="utf-8")
    html = HTML_TEMPLATE.replace("__COMPARISON_JS__", script).replace("__BENCH_DATA__", json_blob)
    output_path.write_text(html, encoding="utf-8")
    print(
        f"Rendered offline HTML report -> {output_path} "
        f"({len(html) // 1024} KiB, {len(baselines)} baseline(s), {len(history)} Revium snapshot(s))"
    )
    return output_path


if __name__ == "__main__":
    generate()

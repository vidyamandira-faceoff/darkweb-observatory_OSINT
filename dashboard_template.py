# -*- coding: utf-8 -*-
"""
Dark Web Observatory - Modern Dashboard Template Generator
Generates a responsive, clear, cyber-threat-intelligence style dashboard.
Includes search, category filtering, status filtering, Card & Table view toggles,
interactive modals for Deep Scans, Target Management, and IP Reputation.
"""

import json

def get_dashboard_html(data=None):
    if data is None:
        data = {}

    initial_json = json.dumps(data)

    html = r"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dark Web Observatory — Threat Intelligence Platform</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg-base: #0a0e17;
            --bg-surface: #111827;
            --bg-elevated: #1a2234;
            --bg-glass: rgba(17, 24, 39, 0.85);
            --border-subtle: #1f2937;
            --border-focus: #374151;
            --text-primary: #f9fafb;
            --text-secondary: #9ca3af;
            --text-muted: #6b7280;
            --green: #10b981;
            --green-glow: rgba(16, 185, 129, 0.15);
            --red: #f43f5e;
            --red-glow: rgba(244, 63, 94, 0.15);
            --amber: #f59e0b;
            --amber-glow: rgba(245, 158, 11, 0.15);
            --cyan: #38bdf8;
            --cyan-glow: rgba(56, 189, 248, 0.15);
            --purple: #a855f7;
            --font-sans: 'Inter', -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            --font-mono: 'JetBrains Mono', monospace;
            --radius-sm: 6px;
            --radius-md: 10px;
            --radius-lg: 14px;
            --shadow-card: 0 4px 20px -2px rgba(0, 0, 0, 0.5);
        }

        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: var(--font-sans);
            background: var(--bg-base);
            color: var(--text-primary);
            min-height: 100vh;
            line-height: 1.5;
            -webkit-font-smoothing: antialiased;
        }

        /* Scrollbar */
        ::-webkit-scrollbar { width: 8px; height: 8px; }
        ::-webkit-scrollbar-track { background: var(--bg-base); }
        ::-webkit-scrollbar-thumb { background: #2d3748; border-radius: 4px; }
        ::-webkit-scrollbar-thumb:hover { background: #4a5568; }

        /* App Container */
        .app-layout {
            display: flex;
            flex-direction: column;
            min-height: 100vh;
        }

        /* Top Navigation Header */
        header.top-bar {
            background: var(--bg-glass);
            backdrop-filter: blur(12px);
            border-bottom: 1px solid var(--border-subtle);
            padding: 14px 28px;
            position: sticky;
            top: 0;
            z-index: 50;
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 16px;
        }

        .brand {
            display: flex;
            align-items: center;
            gap: 12px;
        }
        .brand-icon {
            width: 36px;
            height: 36px;
            background: linear-gradient(135deg, #10b981, #06b6d4);
            border-radius: var(--radius-md);
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 20px;
            box-shadow: 0 0 16px rgba(16, 185, 129, 0.3);
        }
        .brand-text h1 {
            font-size: 1.15rem;
            font-weight: 700;
            letter-spacing: -0.01em;
            color: var(--text-primary);
            display: flex;
            align-items: center;
            gap: 8px;
        }
        .brand-text p {
            font-size: 0.75rem;
            color: var(--text-muted);
            letter-spacing: 0.05em;
            text-transform: uppercase;
        }

        .header-status-group {
            display: flex;
            align-items: center;
            gap: 10px;
            flex-wrap: wrap;
        }

        .pill-badge {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            padding: 4px 10px;
            border-radius: 20px;
            font-size: 0.75rem;
            font-weight: 500;
            border: 1px solid var(--border-subtle);
            background: var(--bg-surface);
        }
        .pill-badge .dot {
            width: 8px;
            height: 8px;
            border-radius: 50%;
        }
        .dot-green { background: var(--green); box-shadow: 0 0 8px var(--green); }
        .dot-red { background: var(--red); box-shadow: 0 0 8px var(--red); }
        .dot-amber { background: var(--amber); box-shadow: 0 0 8px var(--amber); }

        .btn {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            padding: 8px 14px;
            font-size: 0.82rem;
            font-weight: 600;
            font-family: inherit;
            border-radius: var(--radius-sm);
            border: 1px solid transparent;
            cursor: pointer;
            transition: all 0.2s ease;
            text-decoration: none;
        }
        .btn-primary {
            background: #2563eb;
            color: #fff;
            border-color: #3b82f6;
        }
        .btn-primary:hover {
            background: #1d4ed8;
            box-shadow: 0 0 12px rgba(59, 130, 246, 0.35);
        }
        .btn-secondary {
            background: var(--bg-elevated);
            color: var(--text-primary);
            border-color: var(--border-focus);
        }
        .btn-secondary:hover {
            background: #232d42;
            border-color: #4b5563;
        }
        .btn-success {
            background: #059669;
            color: #fff;
            border-color: var(--green);
        }
        .btn-success:hover {
            background: #047857;
            box-shadow: 0 0 12px rgba(16, 185, 129, 0.35);
        }
        .btn-danger {
            background: #be123c;
            color: #fff;
            border-color: var(--red);
        }
        .btn-danger:hover {
            background: #9f1239;
        }

        /* Main View Container */
        main.main-content {
            flex: 1;
            padding: 24px 28px 48px;
            max-width: 1600px;
            margin: 0 auto;
            width: 100%;
        }

        /* KPI Metric Cards */
        .metrics-bar {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
            gap: 16px;
            margin-bottom: 28px;
        }

        .metric-card {
            background: var(--bg-surface);
            border: 1px solid var(--border-subtle);
            border-radius: var(--radius-md);
            padding: 18px 20px;
            box-shadow: var(--shadow-card);
            display: flex;
            flex-direction: column;
            justify-content: space-between;
            position: relative;
            overflow: hidden;
            transition: transform 0.2s, border-color 0.2s;
        }
        .metric-card:hover {
            transform: translateY(-2px);
            border-color: var(--border-focus);
        }
        .metric-card::before {
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 3px;
            background: var(--accent-color, var(--cyan));
        }

        .metric-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 10px;
        }
        .metric-label {
            font-size: 0.78rem;
            font-weight: 600;
            color: var(--text-muted);
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }
        .metric-icon {
            font-size: 1.2rem;
            opacity: 0.8;
        }
        .metric-value {
            font-size: 2rem;
            font-weight: 700;
            letter-spacing: -0.02em;
            color: var(--text-primary);
            line-height: 1;
            margin-bottom: 6px;
        }
        .metric-sub {
            font-size: 0.78rem;
            color: var(--text-secondary);
            display: flex;
            align-items: center;
            gap: 6px;
        }

        /* Navigation Tabs */
        .view-tabs {
            display: flex;
            gap: 8px;
            border-bottom: 1px solid var(--border-subtle);
            margin-bottom: 24px;
            overflow-x: auto;
            padding-bottom: 2px;
        }
        .tab-btn {
            background: transparent;
            border: none;
            color: var(--text-secondary);
            padding: 10px 18px;
            font-size: 0.88rem;
            font-weight: 600;
            font-family: inherit;
            cursor: pointer;
            border-bottom: 2px solid transparent;
            display: flex;
            align-items: center;
            gap: 8px;
            white-space: nowrap;
            transition: all 0.2s ease;
        }
        .tab-btn:hover {
            color: var(--text-primary);
        }
        .tab-btn.active {
            color: var(--cyan);
            border-bottom-color: var(--cyan);
            background: rgba(56, 189, 248, 0.05);
        }
        .tab-badge {
            background: var(--bg-elevated);
            border: 1px solid var(--border-subtle);
            padding: 2px 8px;
            border-radius: 12px;
            font-size: 0.72rem;
            color: var(--text-muted);
        }

        /* Controls: Filter & Search Bar */
        .controls-toolbar {
            background: var(--bg-surface);
            border: 1px solid var(--border-subtle);
            border-radius: var(--radius-md);
            padding: 16px 20px;
            margin-bottom: 24px;
            display: flex;
            flex-direction: column;
            gap: 16px;
        }

        .search-row {
            display: flex;
            gap: 12px;
            align-items: stretch;
            flex-wrap: wrap;
            width: 100%;
        }
        .search-box {
            position: relative;
            flex: 1 1 300px;
            min-width: 0;
            max-width: 100%;
        }
        .search-box input {
            width: 100%;
            box-sizing: border-box;
            background: var(--bg-base);
            border: 1px solid var(--border-subtle);
            border-radius: var(--radius-sm);
            padding: 10px 14px 10px 38px;
            color: var(--text-primary);
            font-family: inherit;
            font-size: 0.88rem;
            transition: border-color 0.2s;
        }
        .search-box input:focus {
            outline: none;
            border-color: var(--cyan);
        }
        .search-box .search-icon {
            position: absolute;
            left: 12px;
            top: 50%;
            transform: translateY(-50%);
            color: var(--text-muted);
            font-size: 14px;
            pointer-events: none;
        }

        .status-filters {
            display: flex;
            gap: 6px;
            flex-wrap: wrap;
        }
        .filter-btn {
            background: var(--bg-elevated);
            border: 1px solid var(--border-subtle);
            color: var(--text-secondary);
            padding: 6px 12px;
            border-radius: 20px;
            font-size: 0.78rem;
            font-weight: 500;
            cursor: pointer;
            transition: all 0.15s;
        }
        .filter-btn:hover {
            color: #fff;
            border-color: var(--border-focus);
        }
        .filter-btn.active {
            background: #1e3a8a;
            color: var(--cyan);
            border-color: var(--cyan);
        }

        .view-switcher {
            display: flex;
            background: var(--bg-base);
            border: 1px solid var(--border-subtle);
            border-radius: var(--radius-sm);
            padding: 3px;
            gap: 2px;
        }
        .view-btn {
            background: transparent;
            border: none;
            color: var(--text-muted);
            padding: 6px 12px;
            font-size: 0.8rem;
            border-radius: 4px;
            cursor: pointer;
            display: flex;
            align-items: center;
            gap: 6px;
            font-family: inherit;
        }
        .view-btn.active {
            background: var(--bg-elevated);
            color: var(--text-primary);
        }

        /* Category Filter Pills */
        .category-pills {
            display: flex;
            gap: 6px;
            overflow-x: auto;
            padding-bottom: 4px;
        }
        .cat-pill {
            background: var(--bg-base);
            border: 1px solid var(--border-subtle);
            color: var(--text-muted);
            padding: 4px 10px;
            border-radius: 16px;
            font-size: 0.75rem;
            cursor: pointer;
            white-space: nowrap;
            transition: all 0.15s;
        }
        .cat-pill:hover {
            border-color: var(--border-focus);
            color: var(--text-secondary);
        }
        .cat-pill.active {
            background: var(--bg-elevated);
            color: #fff;
            border-color: var(--cyan);
            font-weight: 600;
        }

        /* Target Grid (Card View) */
        .targets-grid {
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(330px, 1fr));
            gap: 16px;
        }

        .target-card {
            background: var(--bg-surface);
            border: 1px solid var(--border-subtle);
            border-radius: var(--radius-md);
            padding: 18px;
            box-shadow: var(--shadow-card);
            display: flex;
            flex-direction: column;
            justify-content: space-between;
            transition: border-color 0.2s, transform 0.2s;
            position: relative;
        }
        .target-card:hover {
            border-color: var(--border-focus);
            transform: translateY(-2px);
        }

        .card-top {
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            gap: 12px;
            margin-bottom: 10px;
        }
        .target-title {
            font-size: 0.95rem;
            font-weight: 700;
            color: var(--text-primary);
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
            flex: 1;
        }

        .badge-group {
            display: flex;
            gap: 6px;
            align-items: center;
        }
        .badge {
            font-size: 0.7rem;
            font-weight: 600;
            padding: 2px 7px;
            border-radius: 4px;
            text-transform: uppercase;
            letter-spacing: 0.04em;
        }
        .badge-risk-high { background: rgba(244, 63, 94, 0.15); color: #fb7185; border: 1px solid rgba(244, 63, 94, 0.4); }
        .badge-risk-medium { background: rgba(245, 158, 11, 0.15); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.4); }
        .badge-risk-low { background: rgba(16, 185, 129, 0.15); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.4); }

        .badge-category {
            background: var(--bg-elevated);
            color: var(--text-secondary);
            border: 1px solid var(--border-subtle);
        }

        .onion-box {
            background: var(--bg-base);
            border: 1px solid var(--border-subtle);
            border-radius: var(--radius-sm);
            padding: 6px 10px;
            font-family: var(--font-mono);
            font-size: 0.72rem;
            color: var(--cyan);
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 12px;
            word-break: break-all;
        }
        .copy-btn {
            background: transparent;
            border: none;
            color: var(--text-muted);
            cursor: pointer;
            padding: 2px 6px;
            border-radius: 3px;
            font-size: 0.75rem;
            margin-left: 6px;
        }
        .copy-btn:hover { color: #fff; background: var(--bg-elevated); }

        .status-row {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 10px;
            font-size: 0.8rem;
        }
        .status-pill {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            padding: 3px 8px;
            border-radius: 12px;
            font-weight: 600;
            font-size: 0.74rem;
        }
        .status-pill.up { background: var(--green-glow); color: var(--green); }
        .status-pill.down { background: var(--red-glow); color: var(--red); }
        .status-pill.unknown { background: var(--amber-glow); color: var(--amber); }

        .sparkline-dots {
            display: inline-flex;
            gap: 3px;
            align-items: center;
        }
        .spark-dot {
            width: 7px;
            height: 7px;
            border-radius: 50%;
        }
        .spark-up { background: var(--green); }
        .spark-down { background: var(--red); }
        .spark-none { background: #374151; }

        .card-stats-row {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 8px;
            background: var(--bg-base);
            border-radius: var(--radius-sm);
            padding: 8px 10px;
            font-size: 0.72rem;
            margin-bottom: 14px;
            border: 1px solid rgba(255,255,255,0.03);
        }
        .card-stat-item {
            display: flex;
            flex-direction: column;
        }
        .card-stat-label { color: var(--text-muted); font-size: 0.68rem; text-transform: uppercase; }
        .card-stat-val { font-weight: 600; color: var(--text-primary); }

        .card-actions {
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-top: 1px solid var(--border-subtle);
            padding-top: 12px;
            margin-top: 6px;
        }

        /* Target Table (SOC Analyst View) */
        .table-responsive {
            background: var(--bg-surface);
            border: 1px solid var(--border-subtle);
            border-radius: var(--radius-md);
            overflow-x: auto;
            box-shadow: var(--shadow-card);
        }
        table.soc-table {
            width: 100%;
            border-collapse: collapse;
            font-size: 0.82rem;
            text-align: left;
        }
        table.soc-table th {
            background: var(--bg-elevated);
            color: var(--text-muted);
            padding: 12px 16px;
            font-weight: 600;
            text-transform: uppercase;
            font-size: 0.7rem;
            letter-spacing: 0.05em;
            border-bottom: 1px solid var(--border-subtle);
        }
        table.soc-table td {
            padding: 12px 16px;
            border-bottom: 1px solid var(--border-subtle);
            color: var(--text-secondary);
        }
        table.soc-table tr:hover td {
            background: rgba(255, 255, 255, 0.02);
            color: var(--text-primary);
        }

        /* Modals & Dialogs */
        .modal-overlay {
            position: fixed;
            top: 0;
            left: 0;
            width: 100vw;
            height: 100vh;
            background: rgba(0, 0, 0, 0.75);
            backdrop-filter: blur(6px);
            display: none;
            align-items: center;
            justify-content: center;
            z-index: 1000;
            padding: 20px;
        }
        .modal-overlay.active {
            display: flex;
        }
        .modal-content {
            background: var(--bg-surface);
            border: 1px solid var(--border-focus);
            border-radius: var(--radius-lg);
            width: 100%;
            max-width: 720px;
            max-height: 90vh;
            display: flex;
            flex-direction: column;
            box-shadow: 0 20px 40px rgba(0, 0, 0, 0.8);
            overflow: hidden;
            animation: modalFadeIn 0.2s ease-out;
        }
        @keyframes modalFadeIn {
            from { opacity: 0; transform: scale(0.96); }
            to { opacity: 1; transform: scale(1); }
        }
        .modal-header {
            padding: 18px 24px;
            border-bottom: 1px solid var(--border-subtle);
            display: flex;
            justify-content: space-between;
            align-items: center;
            background: var(--bg-elevated);
        }
        .modal-header h3 {
            font-size: 1.1rem;
            font-weight: 700;
            display: flex;
            align-items: center;
            gap: 8px;
        }
        .modal-close {
            background: transparent;
            border: none;
            color: var(--text-muted);
            font-size: 1.3rem;
            cursor: pointer;
            padding: 4px 8px;
            border-radius: 4px;
        }
        .modal-close:hover { color: #fff; background: rgba(255,255,255,0.1); }
        .modal-body {
            padding: 24px;
            overflow-y: auto;
            flex: 1;
        }

        /* Forms */
        .form-group {
            margin-bottom: 16px;
        }
        .form-group label {
            display: block;
            font-size: 0.78rem;
            font-weight: 600;
            color: var(--text-secondary);
            text-transform: uppercase;
            margin-bottom: 6px;
        }
        .form-control {
            width: 100%;
            background: var(--bg-base);
            border: 1px solid var(--border-subtle);
            border-radius: var(--radius-sm);
            padding: 10px 14px;
            color: var(--text-primary);
            font-family: inherit;
            font-size: 0.9rem;
        }
        .form-control:focus {
            outline: none;
            border-color: var(--cyan);
        }
        .form-row {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 14px;
        }
        .checkbox-label {
            display: flex;
            align-items: center;
            gap: 10px;
            cursor: pointer;
            font-size: 0.85rem;
            color: var(--text-secondary);
            margin-top: 8px;
        }
        .checkbox-label input[type="checkbox"] {
            width: 18px;
            height: 18px;
            accent-color: var(--cyan);
        }

        /* News & Threat Feed Lists */
        .intel-list {
            display: flex;
            flex-direction: column;
            gap: 12px;
        }
        .intel-card {
            background: var(--bg-surface);
            border: 1px solid var(--border-subtle);
            border-radius: var(--radius-md);
            padding: 16px 20px;
            transition: border-color 0.15s;
        }
        .intel-card:hover {
            border-color: var(--border-focus);
        }
        .intel-meta {
            display: flex;
            justify-content: space-between;
            font-size: 0.75rem;
            color: var(--text-muted);
            margin-bottom: 6px;
        }
        .intel-title {
            font-size: 0.98rem;
            font-weight: 600;
            color: var(--text-primary);
            text-decoration: none;
            margin-bottom: 6px;
            display: block;
        }
        .intel-title:hover { color: var(--cyan); }
        .intel-desc {
            font-size: 0.82rem;
            color: var(--text-secondary);
            line-height: 1.5;
        }

        /* Toast Notifications */
        .toast-container {
            position: fixed;
            bottom: 24px;
            right: 24px;
            z-index: 2000;
            display: flex;
            flex-direction: column;
            gap: 10px;
        }
        .toast {
            background: var(--bg-elevated);
            color: #fff;
            border-left: 4px solid var(--cyan);
            border-radius: var(--radius-sm);
            padding: 12px 18px;
            font-size: 0.85rem;
            box-shadow: 0 10px 25px rgba(0, 0, 0, 0.6);
            display: flex;
            align-items: center;
            gap: 10px;
            animation: toastIn 0.2s ease-out;
            min-width: 280px;
        }
        .toast.success { border-left-color: var(--green); }
        .toast.error { border-left-color: var(--red); }
        @keyframes toastIn {
            from { transform: translateX(100%); opacity: 0; }
            to { transform: translateX(0); opacity: 1; }
        }

        /* Empty / No Results State */
        .empty-state {
            text-align: center;
            padding: 60px 20px;
            color: var(--text-muted);
            background: var(--bg-surface);
            border-radius: var(--radius-md);
            border: 1px dashed var(--border-subtle);
        }
        .empty-state p { margin-top: 8px; font-size: 0.88rem; }

        @media(max-width: 768px) {
            header.top-bar { padding: 12px 16px; }
            main.main-content { padding: 16px; }
            .form-row { grid-template-columns: 1fr; }
            .metrics-bar { grid-template-columns: 1fr 1fr; }
        }
    </style>
</head>
<body>
    <div class="app-layout">
        <!-- Top Bar -->
        <header class="top-bar">
            <div class="brand">
                <div class="brand-icon">👁️</div>
                <div class="brand-text">
                    <h1>Dark Web Observatory</h1>
                    <p>Cyber Threat Intelligence & OSINT Surveillance</p>
                </div>
            </div>

            <div class="header-status-group">
                <span class="pill-badge" id="torBadge" title="Checks Tor SOCKS proxy on 127.0.0.1:9050">
                    <span class="dot dot-amber" id="torDot"></span>
                    <span id="torLabel">Checking Tor...</span>
                </span>
                <span class="pill-badge" id="apiBadge">
                    <span class="dot dot-green"></span>
                    <span id="apiLabel">Backend Live</span>
                </span>
                <span class="pill-badge" id="scanTimeBadge">
                    <span>⏱ Last: <span id="lastScanTime">--</span></span>
                </span>

                <button class="btn btn-primary" onclick="triggerFullScan()" id="scanTriggerBtn">
                    <span id="scanBtnIcon">🔄</span> Run Full Scan
                </button>
                <button class="btn btn-secondary" onclick="openAddTargetModal()">
                    ➕ Add Target
                </button>
                <button class="btn btn-secondary" onclick="openDeepScanModal()">
                    🔬 On-Demand Scan
                </button>
            </div>
        </header>

        <!-- Main Content Area -->
        <main class="main-content">
            <!-- KPI Metrics Summary Bar -->
            <div class="metrics-bar">
                <div class="metric-card" style="--accent-color: var(--cyan);">
                    <div class="metric-header">
                        <span class="metric-label">Monitored Services</span>
                        <span class="metric-icon">🎯</span>
                    </div>
                    <div class="metric-value" id="kpiTotal">0</div>
                    <div class="metric-sub" id="kpiCatCount">Across 0 categories</div>
                </div>

                <div class="metric-card" style="--accent-color: var(--green);">
                    <div class="metric-header">
                        <span class="metric-label">Active & Online</span>
                        <span class="metric-icon">🟢</span>
                    </div>
                    <div class="metric-value" style="color: var(--green);" id="kpiUp">0</div>
                    <div class="metric-sub" id="kpiUptimePct">0.0% fleet uptime</div>
                </div>

                <div class="metric-card" style="--accent-color: var(--red);">
                    <div class="metric-header">
                        <span class="metric-label">Offline / Down</span>
                        <span class="metric-icon">🔴</span>
                    </div>
                    <div class="metric-value" style="color: var(--red);" id="kpiDown">0</div>
                    <div class="metric-sub">Seized or unreachable</div>
                </div>

                <div class="metric-card" style="--accent-color: var(--purple);">
                    <div class="metric-header">
                        <span class="metric-label">Deep Scanned</span>
                        <span class="metric-icon">🔬</span>
                    </div>
                    <div class="metric-value" id="kpiDeep">0</div>
                    <div class="metric-sub">Full payload extraction</div>
                </div>

                <div class="metric-card" style="--accent-color: var(--amber);">
                    <div class="metric-header">
                        <span class="metric-label">Harvested IOCs</span>
                        <span class="metric-icon">🚨</span>
                    </div>
                    <div class="metric-value" style="color: var(--amber);" id="kpiIocs">0</div>
                    <div class="metric-sub" id="kpiIocSub">0 Emails · 0 BTC</div>
                </div>
            </div>

            <!-- View Navigation Tabs -->
            <div class="view-tabs">
                <button class="tab-btn active" onclick="switchTab('observatory')">
                    🎯 Target Observatory <span class="tab-badge" id="tabTargetCount">0</span>
                </button>
                <button class="tab-btn" onclick="switchTab('targetManager')">
                    ⚙️ Target Manager
                </button>
                <button class="tab-btn" onclick="switchTab('deepScanLab')">
                    🔬 Deep Scan Studio
                </button>
                <button class="tab-btn" onclick="switchTab('ipReputation')">
                    🛡️ IP Investigator
                </button>
                <button class="tab-btn" onclick="switchTab('threatFeeds')">
                    🌐 Abuse.ch Threat Feeds
                </button>
                <button class="tab-btn" onclick="switchTab('newsFeed')">
                    📰 Cybersecurity News
                </button>
                <button class="tab-btn" onclick="switchTab('trendsView')">
                    📈 Stability & Trends
                </button>
            </div>

            <!-- TAB 1: Target Observatory -->
            <section id="tab-observatory" class="tab-pane">
                <div class="controls-toolbar">
                    <div class="search-row">
                        <div class="search-box">
                            <span class="search-icon">🔍</span>
                            <input type="text" id="targetSearchInput" placeholder="Search 500+ targets by name, onion URL, category, or source..." oninput="resetTargetLimit(); filterTargets()">
                        </div>

                        <div class="status-filters">
                            <button class="filter-btn active" onclick="setStatusFilter('ALL', this)">All</button>
                            <button class="filter-btn" onclick="setStatusFilter('UP', this)">🟢 Online Only</button>
                            <button class="filter-btn" onclick="setStatusFilter('DOWN', this)">🔴 Offline</button>
                            <button class="filter-btn" onclick="setStatusFilter('HIGH_RISK', this)">⚠️ High Risk</button>
                            <button class="filter-btn" onclick="setStatusFilter('DEEP_SCAN', this)">🔬 Deep Scanned</button>
                        </div>

                        <button class="btn btn-secondary" onclick="syncRemoteTargets(this)" title="Fetch real-world .onion lists from alecmuffett & deepdarkCTI">🌐 Sync CTI Feeds</button>

                        <div class="view-switcher">
                            <button class="view-btn active" id="viewBtnCards" onclick="setViewMode('cards')">🔲 Cards</button>
                            <button class="view-btn" id="viewBtnTable" onclick="setViewMode('table')">📋 Table</button>
                        </div>
                    </div>

                    <!-- Category Pills -->
                    <div class="category-pills" id="categoryPillContainer">
                        <!-- Populated by JS -->
                    </div>
                </div>

                <!-- Cards Grid Container -->
                <div id="targetCardsContainer" class="targets-grid">
                    <!-- Populated by JS -->
                </div>

                <!-- SOC Table Container -->
                <div id="targetTableContainer" class="table-responsive" style="display: none;">
                    <table class="soc-table">
                        <thead>
                            <tr>
                                <th>Status</th>
                                <th>Risk</th>
                                <th>Target Name</th>
                                <th>Onion Address</th>
                                <th>Category</th>
                                <th>Source</th>
                                <th>24h Uptime</th>
                                <th>Latency</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody id="targetTableBody">
                            <!-- Populated by JS -->
                        </tbody>
                    </table>
                </div>

                <div id="targetPaginationControls" style="margin-top:16px; text-align:center;"></div>
            </section>

            <!-- TAB 2: Target Manager -->
            <section id="tab-targetManager" class="tab-pane" style="display: none;">
                <div class="controls-toolbar">
                    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:12px;">
                        <div>
                            <h2 style="font-size:1.15rem; font-weight:700;">Target Inventory Management</h2>
                            <p style="color:var(--text-muted); font-size:0.82rem;">Manage local watchlist targets and real-world CTI onion repositories (alecmuffett + deepdarkCTI).</p>
                        </div>
                        <div style="display:flex; gap:8px;">
                            <button class="btn btn-secondary" onclick="syncRemoteTargets(this)">🌐 Sync Real-World Targets</button>
                            <button class="btn btn-primary" onclick="openAddTargetModal()">➕ Add New Target</button>
                        </div>
                    </div>
                    <div class="search-box">
                        <span class="search-icon">🔍</span>
                        <input type="text" id="managerSearchInput" placeholder="Search target inventory by name, .onion address, category, or source..." oninput="renderManagerTable()">
                    </div>
                </div>

                <div class="table-responsive">
                    <table class="soc-table">
                        <thead>
                            <tr>
                                <th>#</th>
                                <th>Target Name</th>
                                <th>Onion Address</th>
                                <th>Category</th>
                                <th>Source</th>
                                <th>Risk</th>
                                <th>Deep Scan</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody id="managerTableBody">
                            <!-- Populated by JS -->
                        </tbody>
                    </table>
                </div>
                <div id="managerPaginationControls" style="margin-top:14px; text-align:center;"></div>
            </section>

            <!-- TAB 3: Deep Scan Studio -->
            <section id="tab-deepScanLab" class="tab-pane" style="display: none;">
                <div class="controls-toolbar">
                    <h2 style="font-size:1.15rem; font-weight:700; margin-bottom:4px;">🔬 Deep Scan & Multi-Page IOC Extraction Lab</h2>
                    <p style="color:var(--text-muted); font-size:0.82rem; margin-bottom:12px;">Submit any <code>.onion</code> or clearnet URL to crawl internal subpages over Tor and extract crypto wallets, emails, messaging handles, domains, IPs, PGP keys, forms, and security headers.</p>
                    <div class="search-row">
                        <div class="search-box">
                            <span class="search-icon">🌐</span>
                            <input type="text" id="deepScanUrlInput" placeholder="https://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion" value="https://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion">
                        </div>
                        <select id="deepScanDepth" class="form-control" style="width:auto; min-width:170px;" title="Crawl depth for subpage IOC discovery">
                            <option value="1">Quick (Landing + 1)</option>
                            <option value="5" selected>Standard (Crawl 5 pages)</option>
                            <option value="10">Thorough (Crawl 10 pages)</option>
                        </select>
                        <button class="btn btn-primary" onclick="executeOnDemandScan()" id="deepScanBtn">
                            🚀 Launch Deep Scan
                        </button>
                    </div>
                    <div style="margin-top:10px; display:flex; gap:8px; align-items:center; flex-wrap:wrap; font-size:0.8rem;">
                        <span style="color:var(--text-muted); font-weight:600;">⚡ 1-Click Live Tests:</span>
                        <button class="pill-badge" style="cursor:pointer; background:rgba(16,185,129,0.1); border-color:var(--green); color:var(--text-primary);" onclick="setAndScan('https://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion')">🦆 DuckDuckGo (.onion)</button>
                        <button class="pill-badge" style="cursor:pointer; background:rgba(56,189,248,0.1); border-color:var(--cyan); color:var(--text-primary);" onclick="setAndScan('http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion')">🧅 Tor Project (.onion)</button>
                        <button class="pill-badge" style="cursor:pointer; background:rgba(168,85,247,0.1); border-color:var(--purple); color:var(--text-primary);" onclick="setAndScan('https://www.dwnewsgngmhlplxy6o2twtfgjnrnjxbegbwqx6wnotdhkzt562tszfid.onion')">📰 Deutsche Welle (.onion)</button>
                    </div>
                </div>

                <div id="deepScanResultContainer" style="display: none;">
                    <!-- Results rendered here -->
                </div>
            </section>

            <!-- TAB 4: IP Reputation Investigator -->
            <section id="tab-ipReputation" class="tab-pane" style="display: none;">
                <div class="controls-toolbar">
                    <h2 style="font-size:1.15rem; font-weight:700; margin-bottom:4px;">🛡️ Live IP Reputation & OSINT Investigator</h2>
                    <p style="color:var(--text-muted); font-size:0.82rem; margin-bottom:12px;">Simultaneously queries Shodan InternetDB (ports/CVEs), Tor Onionoo (Exit/Relay detection), RDAP CIDR ownership, Geolocation/ASN, and 4,000+ local CTI blocklist records.</p>
                    <div class="search-row">
                        <div class="search-box">
                            <span class="search-icon">🔍</span>
                            <input type="text" id="ipInvestigateInput" placeholder="Enter public IPv4/IPv6 address (e.g., 185.220.101.1 or 8.8.8.8)">
                        </div>
                        <button class="btn btn-primary" onclick="executeIpCheck()" id="ipCheckBtn">
                            Analyze IP Address →
                        </button>
                    </div>
                    <div style="margin-top:10px; display:flex; gap:8px; align-items:center; flex-wrap:wrap; font-size:0.8rem;">
                        <span style="color:var(--text-muted); font-weight:600;">⚡ Quick Lookups:</span>
                        <button class="pill-badge" style="cursor:pointer;" onclick="investigateIpValue('185.220.101.1')">🧅 185.220.101.1 (Tor Exit)</button>
                        <button class="pill-badge" style="cursor:pointer;" onclick="investigateIpValue('1.1.1.1')">☁️ 1.1.1.1 (Cloudflare / Shodan Ports)</button>
                        <button class="pill-badge" style="cursor:pointer;" onclick="investigateIpValue('8.8.8.8')">🌐 8.8.8.8 (Google DNS)</button>
                    </div>
                </div>

                <div id="ipResultContainer" style="display: none;">
                    <!-- IP Analysis Results -->
                </div>
            </section>

            <!-- TAB 5: Threat Feeds -->
            <section id="tab-threatFeeds" class="tab-pane" style="display: none;">
                <div class="controls-toolbar">
                    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
                        <div>
                            <h2 style="font-size:1.15rem; font-weight:700;">🌐 Real-World CTI Threat Feeds</h2>
                            <p style="color:var(--text-muted); font-size:0.82rem;">Aggregates live OpenPhish URLs, Emerging Threats &amp; CINS Army attacker IPs, Abuse.ch Feodo C2s, SSL Blacklist certs, and CISA Exploited CVEs.</p>
                        </div>
                        <button class="btn btn-secondary" onclick="refreshThreatFeeds(this)">🔄 Refresh All Threat Feeds</button>
                    </div>
                </div>
                <div id="threatFeedsContainer">
                    <p style="color:var(--text-muted);">Loading threat feed records...</p>
                </div>
            </section>

            <!-- TAB 6: Cybersecurity News -->
            <section id="tab-newsFeed" class="tab-pane" style="display: none;">
                <div class="controls-toolbar">
                    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:12px;">
                        <div>
                            <h2 style="font-size:1.15rem; font-weight:700;">📰 Real-Time Threat Intelligence News (<span id="newsTotalCount">0</span>)</h2>
                            <p style="color:var(--text-muted); font-size:0.82rem;">Live RSS/Atom aggregation from BleepingComputer, KrebsOnSecurity, The Hacker News, CISA, Unit42, SANS ISC, The Record, Dark Reading, Ransomware.live &amp; more.</p>
                        </div>
                        <button class="btn btn-secondary" onclick="refreshNewsFeed()" id="refreshNewsBtn">🔄 Refresh News Feed</button>
                    </div>
                    <div class="search-row" style="margin-bottom:10px;">
                        <div class="search-box">
                            <span class="search-icon">🔍</span>
                            <input type="text" id="newsSearchInput" placeholder="Search cybersecurity headlines, CVEs, ransomware groups, or vendors..." oninput="renderNews(currentNewsCategory)">
                        </div>
                        <select id="newsSourceFilter" class="form-control" style="width:auto; min-width:190px;" onchange="renderNews(currentNewsCategory)">
                            <option value="ALL">All Sources</option>
                        </select>
                    </div>
                    <div class="status-filters" id="newsFilterButtons">
                        <!-- Populated by JS -->
                    </div>
                </div>
                <div class="intel-list" id="newsListContainer">
                    <p style="color:var(--text-muted);">Loading threat feed...</p>
                </div>
                <div id="newsPaginationControls" style="margin-top:16px; text-align:center;"></div>
            </section>

            <!-- TAB 7: Trends & Stability -->
            <section id="tab-trendsView" class="tab-pane" style="display: none;">
                <div class="controls-toolbar">
                    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
                        <div>
                            <h2 style="font-size:1.15rem; font-weight:700; margin-bottom:4px;">📈 Target Stability & Volatility Analysis</h2>
                            <p style="color:var(--text-muted); font-size:0.82rem;">Full rolling uptime reliability, check history, and detected cryptographic hash changes across monitored infrastructure.</p>
                        </div>
                        <button class="btn btn-secondary" onclick="loadTrendsView()">🔄 Refresh Metrics</button>
                    </div>
                </div>
                <div id="trendsContainer">
                    <p style="color:var(--text-muted);">Loading historical trend metrics...</p>
                </div>
            </section>
        </main>
    </div>

    <!-- Add Target Modal -->
    <div class="modal-overlay" id="addTargetModal">
        <div class="modal-content">
            <div class="modal-header">
                <h3>➕ Add New Monitored Target</h3>
                <button class="modal-close" onclick="closeModal('addTargetModal')">&times;</button>
            </div>
            <div class="modal-body">
                <form id="addTargetForm" onsubmit="submitNewTarget(event)">
                    <div class="form-group">
                        <label for="newTargetName">Target Name / Organization</label>
                        <input type="text" id="newTargetName" class="form-control" placeholder="e.g., LockBit 3.0 Portal" required>
                    </div>
                    <div class="form-group">
                        <label for="newTargetUrl">Onion Address (with http:// or https://)</label>
                        <input type="text" id="newTargetUrl" class="form-control" placeholder="http://lockbit777777777777777777777777777777777777777777.onion" required>
                    </div>
                    <div class="form-row">
                        <div class="form-group">
                            <label for="newTargetCategory">Category</label>
                            <select id="newTargetCategory" class="form-control">
                                <option value="ransomware">Ransomware</option>
                                <option value="leak_site">Data Leak Site</option>
                                <option value="forums">Forums & Carding</option>
                                <option value="marketplace">Marketplace</option>
                                <option value="intel">Threat Intel / Tracker</option>
                                <option value="news">News / Journalism</option>
                                <option value="privacy">Privacy & Security</option>
                                <option value="search">Search Engine</option>
                                <option value="social">Social Media</option>
                                <option value="government">Government</option>
                                <option value="email">Email Service</option>
                                <option value="other">Other</option>
                            </select>
                        </div>
                        <div class="form-group">
                            <label for="newTargetRisk">Assigned Risk Level</label>
                            <select id="newTargetRisk" class="form-control">
                                <option value="high">🔴 High Risk</option>
                                <option value="medium">🟡 Medium Risk</option>
                                <option value="low">🟢 Low Risk</option>
                            </select>
                        </div>
                    </div>
                    <div class="form-group">
                        <label class="checkbox-label">
                            <input type="checkbox" id="newTargetDeepScan" checked>
                            Enable Automated Deep Scan & IOC Extraction on Each Run
                        </label>
                    </div>
                    <div style="display:flex; justify-content:flex-end; gap:10px; margin-top:20px;">
                        <button type="button" class="btn btn-secondary" onclick="closeModal('addTargetModal')">Cancel</button>
                        <button type="submit" class="btn btn-primary">Save Target</button>
                    </div>
                </form>
            </div>
        </div>
    </div>

    <!-- Inspect Target / Deep Scan Modal -->
    <div class="modal-overlay" id="inspectModal">
        <div class="modal-content" style="max-width: 800px;">
            <div class="modal-header">
                <h3 id="inspectModalTitle">🔬 Target IOC Intelligence</h3>
                <button class="modal-close" onclick="closeModal('inspectModal')">&times;</button>
            </div>
            <div class="modal-body" id="inspectModalBody">
                <!-- Populated dynamically -->
            </div>
        </div>
    </div>

    <!-- Floating Toast Notifications -->
    <div class="toast-container" id="toastContainer"></div>

    <!-- Initial Data Injected for Standalone/Static Mode -->
    <script id="server-initial-data" type="application/json">
    """ + initial_json + r"""
    </script>

    <script>
        // =====================================================================
        // Observatory Application Core
        // =====================================================================
        let APP_DATA = {
            targets: [],
            categories: [],
            summary: {},
            last_scan: '--',
            tor_online: false,
            news: [],
            threat_feeds: {}
        };

        let currentCategory = 'ALL';
        let currentStatusFilter = 'ALL';
        let currentSearchQuery = '';
        let currentViewMode = 'cards';
        let activeTab = 'observatory';
        let targetsVisibleLimit = 60;
        let managerVisibleLimit = 100;
        let currentNewsCategory = 'ALL';
        let newsVisibleLimit = 60;
        let activeThreatCategory = 'ALL';
        let threatsVisibleLimit = 100;
        let trendsVisibleLimit = 100;
        let cachedTrendsData = null;

        function escHtml(val) {
            if (val === null || val === undefined) return '';
            return String(val)
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#39;');
        }

        function escJs(val) {
            if (val === null || val === undefined) return '';
            return String(val)
                .replace(/\\/g, '\\\\')
                .replace(/'/g, "\\'")
                .replace(/"/g, '\\"')
                .replace(/\n/g, ' ');
        }

        function resetTargetLimit() { targetsVisibleLimit = 60; }

        // Load initial injected data if available
        try {
            const raw = document.getElementById('server-initial-data').textContent.trim();
            if (raw) {
                const parsed = JSON.parse(raw);
                if (parsed.targets) APP_DATA.targets = parsed.targets;
                if (parsed.categories) APP_DATA.categories = parsed.categories;
                if (parsed.summary) APP_DATA.summary = parsed.summary;
                if (parsed.last_scan) APP_DATA.last_scan = parsed.last_scan;
                if (parsed.tor_socks_online !== undefined) APP_DATA.tor_online = parsed.tor_socks_online;
            }
        } catch(e) {
            console.warn("Initial data parse error:", e);
        }

        // Initialize application on page load
        window.addEventListener('DOMContentLoaded', () => {
            updateHeaderStatus();
            updateKpis();
            fetchSystemStatus();
            fetchTargets();
            fetchNews();
            // Periodically check status
            setInterval(fetchSystemStatus, 15000);
        });

        // =====================================================================
        // API Calls & Dynamic Backend Sync (Dual-Port Resilient)
        // =====================================================================
        let API_BASE = '';

        async function getWorkingApiBase() {
            if (API_BASE) return API_BASE;
            const candidates = [
                '',
                'http://127.0.0.1:8080',
                'http://127.0.0.1:5000',
                'http://localhost:8080',
                'http://localhost:5000'
            ];
            for (const base of candidates) {
                try {
                    const r = await fetch(base + '/api/status', { method: 'GET', signal: AbortSignal.timeout(1200) });
                    if (r.ok && (r.headers.get('content-type') || '').includes('application/json')) {
                        API_BASE = base;
                        return API_BASE;
                    }
                } catch(e) {}
            }
            return '';
        }

        async function apiFetch(path, options = {}) {
            const base = await getWorkingApiBase();
            return fetch(base + path, options);
        }

        async function fetchSystemStatus() {
            try {
                const res = await apiFetch('/api/status');
                if (res.ok) {
                    const data = await res.json();
                    APP_DATA.tor_online = data.tor_socks_online;
                    APP_DATA.last_scan = data.last_scan;
                    if (data.summary) APP_DATA.summary = data.summary;
                    document.getElementById('apiBadge').innerHTML = '<span class="dot dot-green"></span><span>Backend Live</span>';
                    updateHeaderStatus();
                    updateKpis();
                } else {
                    document.getElementById('apiBadge').innerHTML = '<span class="dot dot-red"></span><span style="color:var(--red)">Backend Offline</span>';
                    const torDot = document.getElementById('torDot');
                    const torLabel = document.getElementById('torLabel');
                    torDot.className = 'dot dot-red';
                    torLabel.innerHTML = 'Backend Offline (Run: ./start.sh)';
                }
            } catch(e) {
                document.getElementById('apiBadge').innerHTML = '<span class="dot dot-red"></span><span style="color:var(--red)">Backend Offline</span>';
                const torDot = document.getElementById('torDot');
                const torLabel = document.getElementById('torLabel');
                torDot.className = 'dot dot-red';
                torLabel.innerHTML = 'Backend Offline (Run: ./start.sh)';
            }
        }

        async function fetchTargets() {
            try {
                const res = await apiFetch('/api/targets');
                if (res.ok) {
                    const data = await res.json();
                    APP_DATA.targets = data.targets || [];
                    APP_DATA.categories = data.categories || [];
                    renderCategoryPills();
                    renderTargets();
                    renderManagerTable();
                    updateKpis();
                }
            } catch(e) {
                console.error("Targets fetch failed:", e);
                renderCategoryPills();
                renderTargets();
                renderManagerTable();
                updateKpis();
            }
        }

        async function fetchNews() {
            try {
                const res = await apiFetch('/api/news');
                if (res.ok) {
                    const data = await res.json();
                    APP_DATA.news = data.articles || [];
                    renderNews();
                }
            } catch(e) {
                console.warn("News fetch failed:", e);
            }
        }

        // Update header badges
        function updateHeaderStatus() {
            const torDot = document.getElementById('torDot');
            const torLabel = document.getElementById('torLabel');
            if (APP_DATA.tor_online) {
                torDot.className = 'dot dot-green';
                torLabel.innerHTML = 'Tor SOCKS Online';
            } else {
                torDot.className = 'dot dot-red';
                torLabel.innerHTML = 'Tor Offline (9050) <button class="btn btn-secondary" style="font-size:0.7rem; padding:1px 6px; margin-left:4px;" onclick="startTorFromUi()">Start Tor</button>';
            }
            document.getElementById('lastScanTime').textContent = APP_DATA.last_scan || '--';
        }

        async function startTorFromUi(btn) {
            let origHtml = '';
            if (btn) {
                origHtml = btn.innerHTML;
                btn.disabled = true;
                btn.innerHTML = '⏳ Starting Tor...';
            }
            showToast("Starting Tor SOCKS5 proxy on 127.0.0.1:9050...", "info");
            try {
                const res = await apiFetch('/api/start-tor', { method: 'POST' });
                const data = await res.json();
                if (data.success) {
                    showToast(data.message || "Tor started successfully!", "success");
                    setTimeout(fetchSystemStatus, 1500);
                    if (btn) btn.innerHTML = '🟢 Tor Online';
                } else {
                    showToast(data.error || "Failed to start Tor", "error");
                    if (btn) {
                        btn.disabled = false;
                        btn.innerHTML = origHtml;
                    }
                }
            } catch(e) {
                showToast("Request error", "error");
                if (btn) {
                    btn.disabled = false;
                    btn.innerHTML = origHtml;
                }
            }
        }

        // Update KPI metrics cards
        function updateKpis() {
            const targets = APP_DATA.targets;
            const total = targets.length;
            const up = targets.filter(t => String(t.status || '').includes('UP')).length;
            const down = targets.filter(t => t.status === 'DOWN').length;
            const deep = targets.filter(t => t.deep_scan).length;

            let totalIocs = 0;
            let totalEmails = 0;
            let totalBtc = 0;
            targets.forEach(t => {
                totalEmails += (t.emails_count || 0);
                totalBtc += (t.btc_count || 0);
                totalIocs += (t.iocs_count || 0);
            });

            document.getElementById('kpiTotal').textContent = total;
            document.getElementById('kpiCatCount').textContent = `Across ${APP_DATA.categories.length} categories`;
            document.getElementById('kpiUp').textContent = up;
            const pct = total > 0 ? ((up / total) * 100).toFixed(1) : '0.0';
            document.getElementById('kpiUptimePct').textContent = `${pct}% fleet online`;
            document.getElementById('kpiDown').textContent = down;
            document.getElementById('kpiDeep').textContent = deep;
            document.getElementById('kpiIocs').textContent = totalIocs;
            document.getElementById('kpiIocSub').textContent = `${totalEmails} Emails · ${totalBtc} BTC`;
            document.getElementById('tabTargetCount').textContent = total;
        }

        // =====================================================================
        // Rendering: Category Pills & Target Views
        // =====================================================================
        function renderCategoryPills() {
            const container = document.getElementById('categoryPillContainer');
            if (!container) return;
            const cats = ['ALL', ...APP_DATA.categories];
            container.innerHTML = cats.map(cat => {
                const count = cat === 'ALL' ? APP_DATA.targets.length : APP_DATA.targets.filter(t => t.category === cat).length;
                return `<button class="cat-pill ${cat === currentCategory ? 'active' : ''}" onclick="setCategoryFilter('${escJs(cat)}')">${escHtml(cat.toUpperCase())} (${count})</button>`;
            }).join('');
        }

        async function syncRemoteTargets(btn) {
            let orig = '';
            if (btn) { orig = btn.innerHTML; btn.disabled = true; btn.innerHTML = '⏳ Syncing CTI...'; }
            showToast("Fetching real-world dark web lists (alecmuffett + deepdarkCTI)...", "info");
            try {
                const res = await apiFetch('/api/sync-targets', { method: 'POST' });
                const data = await res.json();
                if (data.success) {
                    showToast(data.message || "Synced real-world targets!", "success");
                    fetchTargets();
                    fetchSystemStatus();
                } else {
                    showToast(data.error || "Sync failed", "error");
                }
            } catch(e) {
                showToast("Request failed during sync", "error");
            } finally {
                if (btn) { btn.disabled = false; btn.innerHTML = orig; }
            }
        }

        function setCategoryFilter(cat) {
            currentCategory = cat;
            targetsVisibleLimit = 60;
            renderCategoryPills();
            renderTargets();
        }

        function setStatusFilter(filter, el) {
            currentStatusFilter = filter;
            targetsVisibleLimit = 60;
            document.querySelectorAll('.status-filters .filter-btn').forEach(b => b.classList.remove('active'));
            if (el) el.classList.add('active');
            renderTargets();
        }

        function filterTargets() {
            currentSearchQuery = document.getElementById('targetSearchInput').value.trim().toLowerCase();
            renderTargets();
        }

        function setViewMode(mode) {
            currentViewMode = mode;
            document.getElementById('viewBtnCards').classList.toggle('active', mode === 'cards');
            document.getElementById('viewBtnTable').classList.toggle('active', mode === 'table');
            document.getElementById('targetCardsContainer').style.display = mode === 'cards' ? 'grid' : 'none';
            document.getElementById('targetTableContainer').style.display = mode === 'table' ? 'block' : 'none';
            renderTargets();
        }

        function getFilteredTargets() {
            return APP_DATA.targets.filter(t => {
                if (currentCategory !== 'ALL' && t.category !== currentCategory) return false;
                if (currentStatusFilter === 'UP' && !String(t.status || '').includes('UP')) return false;
                if (currentStatusFilter === 'DOWN' && t.status !== 'DOWN') return false;
                if (currentStatusFilter === 'HIGH_RISK' && t.risk !== 'high') return false;
                if (currentStatusFilter === 'DEEP_SCAN' && !t.deep_scan) return false;
                if (currentSearchQuery) {
                    const matchName = (t.name || '').toLowerCase().includes(currentSearchQuery);
                    const matchUrl = (t.url || '').toLowerCase().includes(currentSearchQuery);
                    const matchCat = (t.category || '').toLowerCase().includes(currentSearchQuery);
                    const matchSrc = (t.source || '').toLowerCase().includes(currentSearchQuery);
                    if (!matchName && !matchUrl && !matchCat && !matchSrc) return false;
                }
                return true;
            });
        }

        function showMoreTargets(step) {
            targetsVisibleLimit += step;
            renderTargets();
        }

        function renderTargets() {
            const filtered = getFilteredTargets();
            const visible = filtered.slice(0, targetsVisibleLimit);
            const pag = document.getElementById('targetPaginationControls');

            if (pag) {
                if (filtered.length > visible.length) {
                    pag.innerHTML = `
                        <p style="color:var(--text-muted); font-size:0.82rem; margin-bottom:10px;">
                            Showing <strong>${visible.length}</strong> of <strong>${filtered.length}</strong> real-world targets
                        </p>
                        <div style="display:flex; gap:10px; justify-content:center; flex-wrap:wrap;">
                            <button class="btn btn-secondary" onclick="showMoreTargets(100)">Load +100 More</button>
                            <button class="btn btn-primary" onclick="showMoreTargets(${filtered.length})">Show All (${filtered.length})</button>
                        </div>`;
                } else {
                    pag.innerHTML = filtered.length ? `<p style="color:var(--text-muted); font-size:0.8rem;">Showing all <strong>${filtered.length}</strong> matching targets</p>` : '';
                }
            }

            if (currentViewMode === 'cards') {
                const container = document.getElementById('targetCardsContainer');
                if (!visible.length) {
                    container.innerHTML = `<div class="empty-state" style="grid-column: 1 / -1;"><h3>No targets match your current filters</h3><p>Try searching with another keyword or resetting status filters.</p></div>`;
                    return;
                }

                container.innerHTML = visible.map(t => {
                    const riskClass = `badge-risk-${t.risk || 'low'}`;
                    const isUp = String(t.status || '').includes('UP');
                    const statusClass = isUp ? 'up' : (t.status === 'DOWN' ? 'down' : 'unknown');
                    const statusText = isUp ? `${escHtml(t.status)} · ${escHtml(t.latency || '0.8s')}` : (t.status === 'DOWN' ? 'OFFLINE' : (t.known_status === 'ONLINE' ? 'CTI ONLINE · PENDING SCAN' : 'PENDING'));

                    const sparkDots = (t.sparkline || []).map(dot => {
                        return `<span class="spark-dot ${dot === 'UP' ? 'spark-up' : 'spark-down'}"></span>`;
                    }).join('');

                    return `
                    <div class="target-card">
                        <div>
                            <div class="card-top">
                                <span class="target-title" title="${escHtml(t.name)}">${escHtml(t.name)}</span>
                                <div class="badge-group">
                                    <span class="badge ${riskClass}">${escHtml((t.risk || 'low').toUpperCase())}</span>
                                    <span class="badge badge-category">${escHtml(t.category)}</span>
                                </div>
                            </div>

                            <div class="onion-box">
                                <span>${escHtml(t.url)}</span>
                                <button class="copy-btn" onclick="copyToClipboard('${escJs(t.url)}', 'Onion address copied!')" title="Copy Address">📋</button>
                            </div>

                            <div class="status-row">
                                <span class="status-pill ${statusClass}">
                                    <span class="dot ${isUp ? 'dot-green' : (t.status === 'DOWN' ? 'dot-red' : 'dot-amber')}"></span>
                                    ${statusText}
                                </span>
                                <div class="sparkline-dots" title="Recent scan history">
                                    ${sparkDots || `<span style="color:#666; font-size:0.7rem;">${escHtml(t.source || 'Local')}</span>`}
                                </div>
                            </div>

                            <div class="card-stats-row">
                                <div class="card-stat-item">
                                    <span class="card-stat-label">24h Uptime</span>
                                    <span class="card-stat-val">${t.uptime_24h || 0}%</span>
                                </div>
                                <div class="card-stat-item">
                                    <span class="card-stat-label">Last Changed</span>
                                    <span class="card-stat-val">${escHtml(t.last_changed || '-')}</span>
                                </div>
                                <div class="card-stat-item">
                                    <span class="card-stat-label">Extracted IOCs</span>
                                    <span class="card-stat-val" style="color:${t.iocs_count > 0 ? 'var(--amber)' : 'inherit'}">${t.iocs_count || 0}</span>
                                </div>
                            </div>
                        </div>

                        <div class="card-actions">
                            <button class="btn btn-secondary" style="font-size:0.75rem; padding:4px 10px;" onclick="inspectTarget(${t.id})">
                                🔬 Inspect IOCs
                            </button>
                            <button class="btn btn-secondary" style="font-size:0.75rem; padding:4px 10px;" onclick="quickScanUrl('${escJs(t.url)}')">
                                ⚡ Deep Scan
                            </button>
                        </div>
                    </div>`;
                }).join('');
            } else {
                const tbody = document.getElementById('targetTableBody');
                if (!visible.length) {
                    tbody.innerHTML = `<tr><td colspan="9" style="text-align:center; padding:30px; color:var(--text-muted);">No targets found matching query.</td></tr>`;
                    return;
                }

                tbody.innerHTML = visible.map(t => {
                    const isUp = String(t.status || '').includes('UP');
                    const statusClass = isUp ? 'up' : (t.status === 'DOWN' ? 'down' : 'unknown');
                    const riskClass = `badge-risk-${t.risk || 'low'}`;
                    return `
                    <tr>
                        <td><span class="status-pill ${statusClass}">${escHtml(t.status)}</span></td>
                        <td><span class="badge ${riskClass}">${escHtml((t.risk || 'low').toUpperCase())}</span></td>
                        <td style="font-weight:600; color:var(--text-primary);">${escHtml(t.name)}</td>
                        <td style="font-family:var(--font-mono); font-size:0.75rem; color:var(--cyan);">
                            ${escHtml((t.url || '').substring(0, 34))}...
                            <button class="copy-btn" onclick="copyToClipboard('${escJs(t.url)}', 'Copied!')">📋</button>
                        </td>
                        <td><span class="badge badge-category">${escHtml(t.category)}</span></td>
                        <td style="font-size:0.75rem; color:var(--text-muted);">${escHtml(t.source || 'Local')}</td>
                        <td>${t.uptime_24h || 0}%</td>
                        <td>${escHtml(t.latency || '-')}</td>
                        <td>
                            <button class="btn btn-secondary" style="font-size:0.72rem; padding:3px 8px;" onclick="inspectTarget(${t.id})">Inspect</button>
                        </td>
                    </tr>`;
                }).join('');
            }
        }

        // Target Manager Table
        function renderManagerTable(limitOverride) {
            const tbody = document.getElementById('managerTableBody');
            if (!tbody) return;
            if (limitOverride) managerVisibleLimit = limitOverride;
            const q = (document.getElementById('managerSearchInput')?.value || '').trim().toLowerCase();
            const list = APP_DATA.targets.filter(t => {
                if (!q) return true;
                return (t.name || '').toLowerCase().includes(q)
                    || (t.url || '').toLowerCase().includes(q)
                    || (t.category || '').toLowerCase().includes(q)
                    || (t.source || '').toLowerCase().includes(q);
            });
            const visible = list.slice(0, managerVisibleLimit);
            tbody.innerHTML = visible.map(t => `
                <tr>
                    <td>${t.id + 1}</td>
                    <td style="font-weight:600; color:var(--text-primary);">${escHtml(t.name)}</td>
                    <td style="font-family:var(--font-mono); font-size:0.75rem; color:var(--cyan); word-break:break-all;">${escHtml(t.url)}</td>
                    <td><span class="badge badge-category">${escHtml(t.category)}</span></td>
                    <td style="font-size:0.75rem; color:var(--text-muted);">${escHtml(t.source || 'Local')}</td>
                    <td><span class="badge badge-risk-${t.risk}">${escHtml((t.risk || 'low').toUpperCase())}</span></td>
                    <td>${t.deep_scan ? '✅ Yes' : '⚪ No'}</td>
                    <td>
                        <button class="btn btn-danger" style="font-size:0.72rem; padding:3px 8px;" onclick="deleteTarget(${t.id}, '${escJs(t.name)}', '${escJs(t.url)}')">Delete</button>
                    </td>
                </tr>
            `).join('');

            const pag = document.getElementById('managerPaginationControls');
            if (pag) {
                if (list.length > visible.length) {
                    pag.innerHTML = `<button class="btn btn-secondary" onclick="renderManagerTable(${managerVisibleLimit + 150})">Load More (${visible.length} / ${list.length})</button> <button class="btn btn-primary" onclick="renderManagerTable(${list.length})">Show All (${list.length})</button>`;
                } else {
                    pag.innerHTML = `<span style="color:var(--text-muted); font-size:0.8rem;">Displaying all ${list.length} targets</span>`;
                }
            }
        }

        // =====================================================================
        // Actions: Deep Scan, Target Add/Delete, IP Check
        // =====================================================================
        async function triggerFullScan() {
            const btn = document.getElementById('scanTriggerBtn');
            btn.disabled = true;
            document.getElementById('scanBtnIcon').textContent = '⏳';
            showToast("Initiating full target scan in background...", "info");

            try {
                const res = await apiFetch('/api/run-scanner', { method: 'POST' });
                const data = await res.json();
                if (data.success) {
                    showToast("Full scan started! Processing targets...", "success");
                    // Poll progress
                    const interval = setInterval(async () => {
                        const statusRes = await apiFetch('/api/scan-status');
                        if (statusRes.ok) {
                            const st = await statusRes.json();
                            if (!st.is_running) {
                                clearInterval(interval);
                                btn.disabled = false;
                                document.getElementById('scanBtnIcon').textContent = '🔄';
                                showToast("Scan completed successfully! Updating dashboard.", "success");
                                fetchTargets();
                                fetchSystemStatus();
                            }
                        }
                    }, 3000);
                } else {
                    btn.disabled = false;
                    document.getElementById('scanBtnIcon').textContent = '🔄';
                    showToast(data.message || "Failed to trigger scan", "error");
                }
            } catch(e) {
                btn.disabled = false;
                document.getElementById('scanBtnIcon').textContent = '🔄';
                showToast("Server request failed", "error");
            }
        }

        async function submitNewTarget(e) {
            e.preventDefault();
            const name = document.getElementById('newTargetName').value.trim();
            const url = document.getElementById('newTargetUrl').value.trim();
            const category = document.getElementById('newTargetCategory').value;
            const risk = document.getElementById('newTargetRisk').value;
            const deep_scan = document.getElementById('newTargetDeepScan').checked;

            try {
                const res = await apiFetch('/api/targets', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ name, url, category, risk, deep_scan })
                });
                const data = await res.json();
                if (data.success) {
                    showToast(`Target '${name}' added!`, "success");
                    closeModal('addTargetModal');
                    document.getElementById('addTargetForm').reset();
                    fetchTargets();
                } else {
                    showToast(data.error || "Failed to add target", "error");
                }
            } catch(err) {
                showToast("Network error saving target", "error");
            }
        }

        async function deleteTarget(idx, name, url = '') {
            if (!confirm(`Are you sure you want to remove target '${name}' from monitoring?`)) return;
            try {
                const base = await getWorkingApiBase();
                const q = url ? `?url=${encodeURIComponent(url)}` : '';
                const res = await fetch(`${base}/api/targets/${idx}${q}`, { method: 'DELETE' });
                const data = await res.json();
                if (data.success) {
                    showToast(`Deleted '${name}'`, "success");
                    fetchTargets();
                    fetchSystemStatus();
                } else {
                    showToast(data.error || "Delete failed", "error");
                }
            } catch(e) {
                showToast("Request failed", "error");
            }
        }

        function setAndScan(url) {
            switchTab('deepScanLab');
            const input = document.getElementById('deepScanUrlInput');
            if (input) input.value = url;
            executeOnDemandScan();
        }

        function quickScanUrl(url) {
            setAndScan(url);
        }

        function _renderPillList(items, prefix, color, copyLabel, emptyMsg) {
            if (!items || !items.length) {
                return `<span style="color:var(--text-muted); font-size:0.82rem;">${emptyMsg}</span>`;
            }
            return items.map(v => `
                <span class="pill-badge" style="margin:3px; max-width:100%; word-break:break-all;">
                    <span style="color:${color}">${prefix}</span> ${escHtml(v)}
                    <button class="copy-btn" onclick="copyToClipboard('${escJs(v)}', '${copyLabel}')">📋</button>
                </span>
            `).join('');
        }

        async function executeOnDemandScan() {
            const input = document.getElementById('deepScanUrlInput');
            const url = input.value.trim();
            if (!url) {
                showToast("Please enter an onion or clearnet URL", "error");
                return;
            }
            const depthEl = document.getElementById('deepScanDepth');
            const maxCrawlPages = depthEl ? parseInt(depthEl.value, 10) : 5;

            const btn = document.getElementById('deepScanBtn');
            const resContainer = document.getElementById('deepScanResultContainer');
            btn.disabled = true;
            btn.innerHTML = '⏳ Crawling & Scanning...';
            resContainer.style.display = 'block';
            resContainer.innerHTML = `
                <div class="empty-state">
                    <div style="font-size:2rem; margin-bottom:10px;">📡</div>
                    <h3>Connecting over Tor SOCKS5 &amp; Crawling Subpages...</h3>
                    <p>Probing target &amp; up to ${maxCrawlPages} internal pages to harvest wallets, emails, handles, IPs, domains, PGP keys, forms, and security headers.</p>
                </div>`;

            try {
                const res = await apiFetch('/api/scan', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ url, max_crawl_pages: maxCrawlPages })
                });

                let data;
                const contentType = res.headers.get('content-type') || '';
                if (contentType.includes('application/json')) {
                    data = await res.json();
                } else {
                    throw new Error(
                        `Backend API unreachable (HTTP ${res.status}). To enable live scans, run './start.sh' and open http://127.0.0.1:8080`
                    );
                }

                btn.disabled = false;
                btn.innerHTML = '🚀 Launch Deep Scan';

                if (!data.success && data.error) {
                    const torBtn = data.tor_offline ? `
                        <div style="margin-top:14px;">
                            <button class="btn btn-primary" onclick="startTorFromUi(this)" style="display:inline-flex; align-items:center; gap:8px;">
                                ⚡ Start Tor SOCKS Proxy (Port 9050)
                            </button>
                        </div>` : '';

                    const offlineSuggestions = data.is_offline_host ? `
                        <div style="margin-top:16px; padding:12px; background:var(--bg-elevated); border-radius:6px; font-size:0.83rem;">
                            <p style="color:var(--text-secondary); margin-bottom:8px;">
                                💡 <b>Tor SOCKS proxy is connected &amp; online</b>, but this particular .onion service did not respond (many dark web sites are intermittent or shut down).
                            </p>
                            <span style="color:var(--text-muted); font-size:0.8rem; display:block; margin-bottom:8px;">Try testing one of these verified active dark web services:</span>
                            <div style="display:flex; gap:8px; justify-content:center; flex-wrap:wrap;">
                                <button class="btn btn-secondary" onclick="setAndScan('https://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion')">🦆 Scan DuckDuckGo (.onion)</button>
                                <button class="btn btn-secondary" onclick="setAndScan('http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion')">🧅 Scan Tor Project (.onion)</button>
                                <button class="btn btn-secondary" onclick="setAndScan('https://www.dwnewsgngmhlplxy6o2twtfgjnrnjxbegbwqx6wnotdhkzt562tszfid.onion')">📰 Scan Deutsche Welle (.onion)</button>
                            </div>
                        </div>` : '';

                    resContainer.innerHTML = `
                    <div class="empty-state" style="border-color:${data.is_offline_host ? 'var(--amber)' : 'var(--red)'};">
                        <h3 style="color:${data.is_offline_host ? 'var(--amber)' : 'var(--red)'};">${data.is_offline_host ? 'Target Site Unreachable' : 'Scan Failed'}</h3>
                        <p>${escHtml(data.error)}</p>
                        ${torBtn}
                        ${offlineSuggestions}
                    </div>`;
                    return;
                }

                const emails = data.emails || [];
                const crypto = data.crypto_addresses || {};
                const btc = crypto.bitcoin || data.bitcoin_addresses || data.bitcoin || [];
                const xmr = crypto.monero || [];
                const eth = crypto.ethereum || [];
                const ltc = crypto.litecoin || [];
                const totalWallets = btc.length + xmr.length + eth.length + ltc.length;

                const onions = data.linked_onions || [];
                const domains = data.clearnet_domains || [];
                const extUrls = data.external_urls || [];
                const ipv4s = data.ipv4_addresses || [];
                const ipv6s = data.ipv6_addresses || [];
                const telegrams = data.telegram_handles || [];
                const msgIds = data.messaging_ids || {};
                const pgps = data.pgp_keys || [];
                const cves = data.cve_ids || [];
                const phones = data.phone_numbers || [];
                const techs = data.technologies || [];
                const forms = data.forms || [];
                const scripts = data.external_scripts || [];
                const cookies = data.cookies || [];
                const crawled = data.crawled_pages || [];
                const meta = data.meta_info || {};
                const sec = data.security_headers || {};
                const srv = data.server_analysis || {};
                const hashes = data.file_hashes || {};
                const allHashes = [...(hashes.sha256 || []), ...(hashes.sha1 || []), ...(hashes.md5 || [])];

                resContainer.innerHTML = `
                <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap:12px; margin-bottom:18px;">
                    <div class="metric-card" style="--accent-color:var(--green)">
                        <span class="metric-label">HTTP ${data.http_code || 200} · ${data.elapsed_seconds || '?'}s</span>
                        <div class="metric-value" style="font-size:1.35rem; line-height:1.25;">${escHtml(data.title || 'Loaded')}</div>
                        <span class="metric-sub">${crawled.length} pages · ${Math.round((data.content_length || 0) / 1024)} KB scanned</span>
                    </div>
                    <div class="metric-card" style="--accent-color:var(--amber)">
                        <span class="metric-label">Crypto Wallets</span>
                        <div class="metric-value">${totalWallets}</div>
                        <span class="metric-sub">BTC:${btc.length} XMR:${xmr.length} ETH:${eth.length} LTC:${ltc.length}</span>
                    </div>
                    <div class="metric-card" style="--accent-color:var(--cyan)">
                        <span class="metric-label">Contacts &amp; Handles</span>
                        <div class="metric-value">${emails.length + telegrams.length}</div>
                        <span class="metric-sub">${emails.length} Emails · ${telegrams.length} Telegram</span>
                    </div>
                    <div class="metric-card" style="--accent-color:var(--purple)">
                        <span class="metric-label">Infrastructure</span>
                        <div class="metric-value">${onions.length + domains.length}</div>
                        <span class="metric-sub">${onions.length} .onion · ${domains.length} clearnet · ${ipv4s.length} IPs</span>
                    </div>
                    <div class="metric-card" style="--accent-color:var(--red)">
                        <span class="metric-label">Attack Surface</span>
                        <div class="metric-value">${forms.length + scripts.length}</div>
                        <span class="metric-sub">${forms.length} Forms · ${scripts.length} Scripts · ${techs.length} Techs</span>
                    </div>
                </div>

                ${meta.description || techs.length ? `
                <div class="controls-toolbar" style="margin-bottom:14px;">
                    <h3 style="font-size:0.95rem; font-weight:700; margin-bottom:8px;">🧩 Metadata &amp; Technology Stack</h3>
                    ${meta.description ? `<p style="font-size:0.84rem; color:var(--text-secondary); margin-bottom:10px;"><strong>Description:</strong> ${escHtml(meta.description)}</p>` : ''}
                    <div style="display:flex; flex-wrap:wrap; gap:6px; align-items:center;">
                        <strong style="font-size:0.8rem; color:var(--text-muted); margin-right:6px;">Detected Stack:</strong>
                        ${techs.length ? techs.map(t => `<span class="badge badge-category" style="color:var(--cyan);">${escHtml(t)}</span>`).join('') : '<span style="color:var(--text-muted); font-size:0.8rem;">No specific framework signatures</span>'}
                        ${meta.language ? `<span class="badge badge-category">Lang: ${escHtml(meta.language)}</span>` : ''}
                    </div>
                </div>` : ''}

                <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap:14px; margin-bottom:14px;">
                    <div class="controls-toolbar">
                        <h3 style="font-size:0.95rem; font-weight:700; margin-bottom:10px;">📬 Emails &amp; Messaging (${emails.length + telegrams.length + (msgIds.session_ids?.length || 0) + (msgIds.tox_ids?.length || 0)})</h3>
                        <div style="margin-bottom:8px;">${_renderPillList(emails, '@', 'var(--cyan)', 'Email copied', 'No email addresses detected')}</div>
                        ${telegrams.length ? `<div style="margin-top:8px;"><strong style="font-size:0.78rem; color:var(--text-muted);">Telegram / @Handles:</strong><br>${_renderPillList(telegrams, '✈️', 'var(--cyan)', 'Handle copied', '')}</div>` : ''}
                        ${(msgIds.session_ids?.length || msgIds.tox_ids?.length || msgIds.jabber_xmpp?.length) ? `<div style="margin-top:8px;"><strong style="font-size:0.78rem; color:var(--text-muted);">Session / Tox / XMPP:</strong><br>${_renderPillList([...(msgIds.session_ids || []), ...(msgIds.tox_ids || []), ...(msgIds.jabber_xmpp || [])], '💬', 'var(--purple)', 'ID copied', '')}</div>` : ''}
                        ${phones.length ? `<div style="margin-top:8px;"><strong style="font-size:0.78rem; color:var(--text-muted);">Phone Numbers:</strong><br>${_renderPillList(phones, '📞', 'var(--green)', 'Phone copied', '')}</div>` : ''}
                    </div>

                    <div class="controls-toolbar">
                        <h3 style="font-size:0.95rem; font-weight:700; margin-bottom:10px;">💰 Cryptocurrency Wallets (${totalWallets})</h3>
                        <div>${totalWallets ? `
                            ${btc.length ? `<div style="margin-bottom:6px;"><strong style="font-size:0.78rem; color:var(--amber);">Bitcoin (BTC Verified):</strong><br>${_renderPillList(btc, '₿', 'var(--amber)', 'BTC copied', '')}</div>` : ''}
                            ${xmr.length ? `<div style="margin-bottom:6px;"><strong style="font-size:0.78rem; color:var(--amber);">Monero (XMR):</strong><br>${_renderPillList(xmr, 'ɱ', 'var(--amber)', 'XMR copied', '')}</div>` : ''}
                            ${eth.length ? `<div style="margin-bottom:6px;"><strong style="font-size:0.78rem; color:var(--cyan);">Ethereum (ETH):</strong><br>${_renderPillList(eth, 'Ξ', 'var(--cyan)', 'ETH copied', '')}</div>` : ''}
                            ${ltc.length ? `<div><strong style="font-size:0.78rem; color:var(--text-secondary);">Litecoin (LTC):</strong><br>${_renderPillList(ltc, 'Ł', 'var(--text-primary)', 'LTC copied', '')}</div>` : ''}
                        ` : '<span style="color:var(--text-muted); font-size:0.82rem;">No verified cryptocurrency wallet addresses detected</span>'}</div>
                    </div>
                </div>

                <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap:14px; margin-bottom:14px;">
                    <div class="controls-toolbar">
                        <h3 style="font-size:0.95rem; font-weight:700; margin-bottom:10px;">🧅 Linked .onion Mirrors (${onions.length})</h3>
                        <div>${onions.length ? onions.map(o => `
                            <span class="pill-badge" style="margin:3px;">
                                <span style="color:var(--purple)">🧅</span> ${escHtml(o)}
                                <button class="copy-btn" onclick="copyToClipboard('http://${escJs(o)}', 'Onion copied')">📋</button>
                                <button class="copy-btn" onclick="setAndScan('http://${escJs(o)}')" title="Pivot Scan">⚡</button>
                            </span>`).join('') : '<span style="color:var(--text-muted); font-size:0.82rem;">No linked .onion addresses found</span>'}</div>
                    </div>

                    <div class="controls-toolbar">
                        <h3 style="font-size:0.95rem; font-weight:700; margin-bottom:10px;">🌐 Clearnet Domains &amp; Leaked IPs (${domains.length + ipv4s.length + ipv6s.length})</h3>
                        <div>${_renderPillList(domains, '🌐', 'var(--cyan)', 'Domain copied', 'No external clearnet domains found')}</div>
                        ${ipv4s.length ? `<div style="margin-top:8px;"><strong style="font-size:0.78rem; color:var(--red);">Public IPv4s:</strong><br>${ipv4s.map(ip => `
                            <span class="pill-badge" style="margin:3px;">
                                <span style="color:var(--red)">IP</span> ${escHtml(ip)}
                                <button class="copy-btn" onclick="investigateIpValue('${escJs(ip)}')" title="Investigate IP">🛡️</button>
                            </span>`).join('')}</div>` : ''}
                        ${ipv6s.length ? `<div style="margin-top:8px;"><strong style="font-size:0.78rem; color:var(--amber);">IPv6s:</strong><br>${_renderPillList(ipv6s, 'IPv6', 'var(--amber)', 'IPv6 copied', '')}</div>` : ''}
                    </div>
                </div>

                ${crawled.length ? `
                <div class="controls-toolbar" style="margin-bottom:14px;">
                    <h3 style="font-size:0.95rem; font-weight:700; margin-bottom:10px;">🕸️ Crawled Pages (${crawled.length})</h3>
                    <div class="table-responsive">
                        <table class="soc-table">
                            <thead><tr><th>HTTP</th><th>URL</th><th>Title</th><th>Size</th></tr></thead>
                            <tbody>
                                ${crawled.map(p => `
                                    <tr>
                                        <td><span class="status-pill ${p.http_code < 400 ? 'up' : 'down'}">${p.http_code}</span></td>
                                        <td style="font-family:var(--font-mono); font-size:0.75rem; color:var(--cyan); word-break:break-all;">${escHtml(p.url)}</td>
                                        <td>${escHtml(p.title)}</td>
                                        <td>${Math.round((p.content_length || 0) / 1024)} KB</td>
                                    </tr>`).join('')}
                            </tbody>
                        </table>
                    </div>
                </div>` : ''}

                <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap:14px; margin-bottom:14px;">
                    <div class="controls-toolbar">
                        <h3 style="font-size:0.95rem; font-weight:700; margin-bottom:10px;">🛡️ Server &amp; Security Headers</h3>
                        <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px; font-size:0.82rem;">
                            <div><strong style="color:var(--text-muted);">Server Banner:</strong> ${escHtml(srv.server || 'Hidden')}</div>
                            <div><strong style="color:var(--text-muted);">X-Powered-By:</strong> ${escHtml(srv.x_powered_by || 'None')}</div>
                            <div><strong style="color:var(--text-muted);">Real IP Header:</strong> <span style="color:${srv.real_ip_leaked !== 'No' ? 'var(--red)' : 'var(--green)'};">${escHtml(srv.real_ip_leaked || 'No')}</span></div>
                            <div><strong style="color:var(--text-muted);">CSP Header:</strong> ${sec.csp !== 'Missing' ? '<span style="color:var(--green)">Enforced</span>' : '<span style="color:var(--amber)">Missing</span>'}</div>
                            <div><strong style="color:var(--text-muted);">X-Frame-Options:</strong> ${escHtml(sec.x_frame_options || 'Missing')}</div>
                            <div><strong style="color:var(--text-muted);">Referrer-Policy:</strong> ${escHtml(sec.referrer_policy || 'Missing')}</div>
                        </div>
                    </div>

                    <div class="controls-toolbar">
                        <h3 style="font-size:0.95rem; font-weight:700; margin-bottom:10px;">🔑 PGP Keys, CVEs, Forms &amp; Scripts</h3>
                        <div style="font-size:0.82rem;">
                            <div><strong>PGP Keys (${pgps.length}):</strong> ${pgps.length ? _renderPillList(pgps, '🔑', 'var(--green)', 'PGP copied', '') : '<span style="color:var(--text-muted);">None detected</span>'}</div>
                            <div style="margin-top:6px;"><strong>CVE References (${cves.length}):</strong> ${cves.length ? _renderPillList(cves, '⚠️', 'var(--red)', 'CVE copied', '') : '<span style="color:var(--text-muted);">None detected</span>'}</div>
                            <div style="margin-top:6px;"><strong>HTML Forms (${forms.length}):</strong> ${forms.length ? forms.slice(0, 8).map(f => `<span class="pill-badge" style="margin:2px;">${escHtml(f.method)} ${escHtml(f.action)} (${(f.inputs || []).length} fields)</span>`).join('') : '<span style="color:var(--text-muted);">None</span>'}</div>
                            <div style="margin-top:6px;"><strong>Cookies (${cookies.length}):</strong> ${cookies.length ? cookies.map(c => `<span class="pill-badge" style="margin:2px;">${escHtml(c.name)} ${c.httponly ? '🔒HttpOnly' : ''}</span>`).join('') : '<span style="color:var(--text-muted);">None</span>'}</div>
                        </div>
                    </div>
                </div>

                ${extUrls.length || scripts.length || allHashes.length ? `
                <div class="controls-toolbar">
                    <h3 style="font-size:0.95rem; font-weight:700; margin-bottom:8px;">🔗 External URLs (${extUrls.length}), Scripts (${scripts.length}) &amp; Hashes (${allHashes.length})</h3>
                    ${extUrls.length ? `<div style="margin-bottom:8px;"><strong style="font-size:0.78rem; color:var(--text-muted);">External Links (showing ${Math.min(extUrls.length, 40)} of ${extUrls.length}):</strong><br>${_renderPillList(extUrls.slice(0, 40), '↗', 'var(--cyan)', 'URL copied', '')}</div>` : ''}
                    ${scripts.length ? `<div style="margin-bottom:8px;"><strong style="font-size:0.78rem; color:var(--text-muted);">External Scripts:</strong><br>${_renderPillList(scripts.slice(0, 20), '📜', 'var(--amber)', 'Script URL copied', '')}</div>` : ''}
                    ${allHashes.length ? `<div><strong style="font-size:0.78rem; color:var(--text-muted);">Hashes Detected:</strong><br>${_renderPillList(allHashes.slice(0, 20), '#', 'var(--purple)', 'Hash copied', '')}</div>` : ''}
                </div>` : ''}`;
            } catch(e) {
                btn.disabled = false;
                btn.innerHTML = '🚀 Launch Deep Scan';
                resContainer.innerHTML = `
                <div class="empty-state" style="border-color:var(--red);">
                    <h3 style="color:var(--red);">Backend Server Not Reachable</h3>
                    <p style="margin-bottom:12px;">${escHtml(e.message)}</p>
                    <div style="background:var(--bg-elevated); padding:10px 14px; border-radius:6px; font-size:0.8rem; text-align:left; font-family:var(--font-mono); color:var(--text-secondary); max-width:550px; margin:0 auto;">
                        <span style="color:var(--cyan)"># Launch the real backend server:</span><br>
                        ./start.sh<br>
                        <span style="color:var(--text-muted)"># Open dashboard at: <b>http://127.0.0.1:8080</b></span>
                    </div>
                </div>`;
            }
        }

        function investigateIpValue(ip) {
            switchTab('ipReputation');
            const inp = document.getElementById('ipInvestigateInput');
            if (inp) inp.value = ip;
            executeIpCheck();
        }

        async function executeIpCheck() {
            const input = document.getElementById('ipInvestigateInput');
            const ip = input.value.trim();
            if (!ip) {
                showToast("Enter a valid IP address", "error");
                return;
            }

            const btn = document.getElementById('ipCheckBtn');
            const resContainer = document.getElementById('ipResultContainer');
            btn.disabled = true;
            btn.innerHTML = '⏳ Querying 5 OSINT Sources...';
            resContainer.style.display = 'block';
            resContainer.innerHTML = `<div class="empty-state"><p>Querying Shodan InternetDB (ports/CVEs), Tor Onionoo (exit nodes), RDAP CIDR registry, Geolocation, and 4,300+ threat indicators...</p></div>`;

            try {
                const res = await apiFetch('/api/check-ip', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ ip })
                });
                const data = await res.json();
                btn.disabled = false;
                btn.innerHTML = 'Analyze IP Address →';

                if (!data.success) {
                    resContainer.innerHTML = `<div class="empty-state"><h3 style="color:var(--red);">Lookup Failed</h3><p>${escHtml(data.error)}</p></div>`;
                    return;
                }

                const d = data.data;
                const sh = d.shodan || {};
                const rdap = d.rdap || {};
                const relays = d.tor_relays || [];
                const riskColor = d.abuseConfidenceScore > 75 ? 'var(--red)' : (d.abuseConfidenceScore > 30 ? 'var(--amber)' : 'var(--green)');

                let threatsHtml = '';
                if (d.threat_matches && d.threat_matches.length > 0) {
                    threatsHtml = `
                    <div style="margin-top:14px; background:rgba(244,63,94,0.1); border:1px solid var(--red); border-radius:var(--radius-sm); padding:12px;">
                        <h4 style="color:var(--red); margin-bottom:6px;">🚨 CONFIRMED THREAT BLOCKLIST MATCHES (${d.threat_matches.length})</h4>
                        ${d.threat_matches.map(m => `<div style="font-size:0.8rem; color:#fca5a5;">• ${escHtml(m.source)} — <strong>${escHtml(m.category)}</strong>: ${escHtml(m.details)}</div>`).join('')}
                    </div>`;
                }

                let torHtml = '';
                if (relays.length > 0) {
                    torHtml = `
                    <div class="controls-toolbar" style="margin-bottom:14px; border-color:var(--purple);">
                        <h3 style="font-size:0.95rem; font-weight:700; color:var(--purple); margin-bottom:10px;">🧅 Live Tor Relay / Exit Node Telemetry (Tor Onionoo)</h3>
                        ${relays.map(rl => `
                            <div style="padding:10px; background:var(--bg-elevated); border-radius:6px; margin-bottom:8px; font-size:0.82rem;">
                                <div><strong>Nickname:</strong> ${escHtml(rl.nickname)} &nbsp;|&nbsp; <strong>Status:</strong> ${rl.running ? '<span style="color:var(--green)">RUNNING</span>' : 'Offline'} &nbsp;|&nbsp; <strong>Tor v${escHtml(rl.version)}</strong></div>
                                <div style="margin-top:4px;"><strong>Flags:</strong> ${(rl.flags || []).map(fl => `<span class="badge badge-category">${escHtml(fl)}</span>`).join(' ')}</div>
                                <div style="margin-top:4px; color:var(--text-muted);"><strong>Bandwidth:</strong> ${Math.round((rl.observed_bandwidth || 0) / 1024)} KB/s · <strong>Fingerprint:</strong> <span style="font-family:var(--font-mono);">${escHtml(rl.fingerprint)}</span></div>
                                ${rl.contact ? `<div style="margin-top:4px; color:var(--text-secondary);"><strong>Contact:</strong> ${escHtml(rl.contact)}</div>` : ''}
                            </div>
                        `).join('')}
                    </div>`;
                }

                const ports = sh.ports || [];
                const vulns = sh.vulns || [];
                const cpes = sh.cpes || [];
                const hostnames = sh.hostnames || [];
                const tags = sh.tags || [];

                resContainer.innerHTML = `
                <div class="metric-card" style="--accent-color:${riskColor}; margin-bottom:16px;">
                    <div class="metric-header">
                        <span class="metric-label">Reputation &amp; Threat Verdict</span>
                        <span class="badge ${d.abuseConfidenceScore > 50 ? 'badge-risk-high' : 'badge-risk-low'}">Risk Score: ${d.abuseConfidenceScore}%</span>
                    </div>
                    <div class="metric-value" style="color:${riskColor}; font-size:1.45rem;">${d.is_confirmed_malicious ? 'MALICIOUS / THREAT ACTOR' : (d.is_tor_exit ? 'TOR EXIT NODE' : (d.abuseConfidenceScore > 40 ? 'SUSPICIOUS / HOSTING / VULNERABLE' : 'CLEAN / BENIGN'))}</div>
                    <p style="font-size:0.84rem; color:var(--text-secondary); margin-top:6px;">
                        Target: <strong>${escHtml(d.ip)}</strong> · ${escHtml(d.city)}, ${escHtml(d.region || '')} ${escHtml(d.country)} (${escHtml(d.countryCode)}) · Reverse DNS: <strong>${escHtml(d.reverse_dns || 'None')}</strong>
                    </p>
                    <div style="display:flex; gap:8px; flex-wrap:wrap; margin-top:10px;">
                        <span class="badge badge-category">${escHtml(d.usageType)}</span>
                        ${d.is_proxy ? '<span class="badge badge-risk-medium">PROXY / VPN DETECTED</span>' : ''}
                        ${d.is_hosting ? '<span class="badge badge-category">CLOUD / DATACENTER</span>' : ''}
                        ${d.is_tor_exit ? '<span class="badge badge-risk-high">TOR EXIT NODE</span>' : ''}
                        ${vulns.length ? `<span class="badge badge-risk-high">${vulns.length} KNOWN CVEs</span>` : ''}
                    </div>
                    ${threatsHtml}
                </div>

                ${torHtml}

                <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap:14px; margin-bottom:14px;">
                    <div class="controls-toolbar">
                        <h3 style="font-size:0.95rem; font-weight:700; margin-bottom:10px;">🔍 Shodan InternetDB Attack Surface</h3>
                        <div style="font-size:0.82rem;">
                            <div style="margin-bottom:8px;"><strong>Open Ports (${ports.length}):</strong><br>${ports.length ? ports.map(p => `<span class="pill-badge" style="margin:2px; color:var(--cyan);">:${p}</span>`).join('') : '<span style="color:var(--text-muted);">No open ports indexed</span>'}</div>
                            <div style="margin-bottom:8px;"><strong>Known CVEs (${vulns.length}):</strong><br>${vulns.length ? _renderPillList(vulns, '⚠️', 'var(--red)', 'CVE copied', '') : '<span style="color:var(--text-muted);">No CVEs indexed</span>'}</div>
                            <div style="margin-bottom:8px;"><strong>Hostnames (${hostnames.length}):</strong><br>${hostnames.length ? _renderPillList(hostnames, '🌐', 'var(--green)', 'Hostname copied', '') : '<span style="color:var(--text-muted);">None</span>'}</div>
                            <div><strong>CPEs / Software:</strong> ${cpes.length ? cpes.map(c => `<span class="pill-badge" style="margin:2px;">${escHtml(c)}</span>`).join('') : '<span style="color:var(--text-muted);">None</span>'}</div>
                            ${tags.length ? `<div style="margin-top:6px;"><strong>Tags:</strong> ${tags.map(t => `<span class="badge badge-category">${escHtml(t)}</span>`).join(' ')}</div>` : ''}
                        </div>
                    </div>

                    <div class="controls-toolbar">
                        <h3 style="font-size:0.95rem; font-weight:700; margin-bottom:10px;">🌍 Geolocation, ASN &amp; RDAP Registry</h3>
                        <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px; font-size:0.82rem;">
                            <div><strong style="color:var(--text-muted);">ISP:</strong> ${escHtml(d.isp)}</div>
                            <div><strong style="color:var(--text-muted);">Organization:</strong> ${escHtml(d.org)}</div>
                            <div><strong style="color:var(--text-muted);">ASN:</strong> ${escHtml(d.asn)}</div>
                            <div><strong style="color:var(--text-muted);">Timezone:</strong> ${escHtml(d.timezone || 'N/A')}</div>
                            <div><strong style="color:var(--text-muted);">Coordinates:</strong> ${d.lat !== undefined && d.lat !== null ? `${d.lat}, ${d.lon}` : 'N/A'}</div>
                            <div><strong style="color:var(--text-muted);">Reverse PTR:</strong> ${escHtml(d.reverse_dns || 'None')}</div>
                            <div><strong style="color:var(--text-muted);">RDAP Network:</strong> ${escHtml(rdap.name || 'N/A')}</div>
                            <div><strong style="color:var(--text-muted);">CIDR / Range:</strong> ${escHtml((rdap.cidrs && rdap.cidrs.join(', ')) || (rdap.startAddress ? `${rdap.startAddress} - ${rdap.endAddress}` : 'N/A'))}</div>
                        </div>
                    </div>
                </div>`;
            } catch(e) {
                btn.disabled = false;
                btn.innerHTML = 'Analyze IP Address →';
                resContainer.innerHTML = `<div class="empty-state"><p style="color:var(--red);">Error checking IP</p></div>`;
            }
        }

        async function inspectTarget(id) {
            const target = APP_DATA.targets.find(t => t.id === id);
            if (!target) return;

            document.getElementById('inspectModalTitle').textContent = `🔬 Intelligence Drilldown: ${target.name}`;
            const body = document.getElementById('inspectModalBody');
            const dd = target.deep_details || {};
            const emails = dd.emails || [];
            const btc = dd.bitcoin || [];
            const onions = dd.onions || [];
            const techs = dd.technologies || [];
            const domains = dd.domains || [];
            const ipv4 = dd.ipv4 || [];

            body.innerHTML = `
            <div style="margin-bottom:16px;">
                <div class="onion-box">
                    <span>${escHtml(target.url)}</span>
                    <button class="copy-btn" onclick="copyToClipboard('${escJs(target.url)}', 'Copied')">📋 Copy</button>
                </div>
                <div style="display:flex; gap:8px; flex-wrap:wrap; margin-bottom:12px;">
                    <span class="badge badge-risk-${target.risk}">${escHtml((target.risk || 'low').toUpperCase())} RISK</span>
                    <span class="badge badge-category">${escHtml(target.category)}</span>
                    <span class="badge badge-category">${escHtml(target.source || 'Local Watchlist')}</span>
                    <span class="status-pill ${String(target.status || '').includes('UP') ? 'up' : 'down'}">${escHtml(target.status)}</span>
                </div>
                ${target.title ? `<p style="font-size:0.84rem; color:var(--text-secondary);"><strong>Observed Page Title:</strong> ${escHtml(target.title)}</p>` : ''}
            </div>

            <div class="controls-toolbar" style="margin-bottom:14px;">
                <h4 style="font-size:0.85rem; color:var(--cyan); margin-bottom:8px;">Operational Metrics</h4>
                <div style="display:grid; grid-template-columns: repeat(3, 1fr); gap:10px; font-size:0.82rem;">
                    <div><span style="color:var(--text-muted);">24h Uptime:</span> <strong>${target.uptime_24h || 0}%</strong></div>
                    <div><span style="color:var(--text-muted);">Latency:</span> <strong>${escHtml(target.latency || '-')}</strong></div>
                    <div><span style="color:var(--text-muted);">Last Content Change:</span> <strong>${escHtml(target.last_changed || '-')}</strong></div>
                </div>
            </div>

            <div class="controls-toolbar">
                <h4 style="font-size:0.85rem; color:var(--amber); margin-bottom:8px;">Harvested Indicators of Compromise (IOCs)</h4>
                ${target.has_deep_data ? `
                    <div style="font-size:0.82rem; display:grid; gap:8px;">
                        <div><strong>Server:</strong> ${escHtml(dd.server || 'Unknown')} &nbsp;|&nbsp; <strong>Forms:</strong> ${dd.forms || 0} &nbsp;|&nbsp; <strong>Tech:</strong> ${techs.length ? techs.map(x => escHtml(x)).join(', ') : 'None'}</div>
                        <div><strong>Emails (${emails.length}):</strong><br>${_renderPillList(emails, '@', 'var(--cyan)', 'Email copied', 'None')}</div>
                        <div><strong>Bitcoin Wallets (${btc.length}):</strong><br>${_renderPillList(btc, '₿', 'var(--amber)', 'BTC copied', 'None')}</div>
                        <div><strong>Linked Onions (${onions.length}):</strong><br>${_renderPillList(onions, '🧅', 'var(--purple)', 'Onion copied', 'None')}</div>
                        ${domains.length ? `<div><strong>Clearnet Domains (${domains.length}):</strong><br>${_renderPillList(domains.slice(0, 20), '🌐', 'var(--cyan)', 'Domain copied', '')}</div>` : ''}
                        ${ipv4.length ? `<div><strong>IPs (${ipv4.length}):</strong><br>${_renderPillList(ipv4, 'IP', 'var(--red)', 'IP copied', '')}</div>` : ''}
                    </div>
                ` : `<div style="font-size:0.85rem; color:var(--text-secondary); margin-bottom:6px;">No cached deep scan payload yet for this target. Click below to run a live multi-page crawl over Tor!</div>`}
                <button class="btn btn-primary" style="margin-top:12px; font-size:0.8rem;" onclick="closeModal('inspectModal'); quickScanUrl('${escJs(target.url)}')">
                    Re-Scan Target Live Now →
                </button>
            </div>`;

            openModal('inspectModal');
        }

        // =====================================================================
        // Tab Navigation & Utility UI
        // =====================================================================
        function switchTab(tabId) {
            activeTab = tabId;
            document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
            document.querySelectorAll('.tab-pane').forEach(p => p.style.display = 'none');

            const activeBtn = Array.from(document.querySelectorAll('.tab-btn')).find(b => b.getAttribute('onclick').includes(tabId));
            if (activeBtn) activeBtn.classList.add('active');

            const targetPane = document.getElementById(`tab-${tabId}`);
            if (targetPane) targetPane.style.display = 'block';

            if (tabId === 'threatFeeds') loadThreatFeedsView();
            if (tabId === 'trendsView') loadTrendsView();
        }

        function openModal(id) { document.getElementById(id).classList.add('active'); }
        function closeModal(id) { document.getElementById(id).classList.remove('active'); }
        function openAddTargetModal() { openModal('addTargetModal'); }
        function openDeepScanModal() { switchTab('deepScanLab'); }

        function copyToClipboard(text, msg) {
            navigator.clipboard.writeText(text).then(() => {
                showToast(msg || "Copied to clipboard!", "success");
            }).catch(() => {
                showToast("Failed to copy", "error");
            });
        }

        function showToast(message, type = 'info') {
            const container = document.getElementById('toastContainer');
            const toast = document.createElement('div');
            toast.className = `toast ${type}`;
            const icon = type === 'success' ? '✓' : (type === 'error' ? '✕' : 'ℹ');
            toast.innerHTML = `<span style="font-weight:bold">${icon}</span> <span>${escHtml(message)}</span>`;
            container.appendChild(toast);
            setTimeout(() => {
                toast.style.opacity = '0';
                toast.style.transform = 'translateY(10px)';
                setTimeout(() => toast.remove(), 200);
            }, 3500);
        }

        // News rendering (supports 13+ sources, live search, source dropdown, pagination)
        function renderNews(filterCat = 'ALL', limitOverride = null) {
            currentNewsCategory = filterCat || 'ALL';
            if (limitOverride) newsVisibleLimit = limitOverride;
            const container = document.getElementById('newsListContainer');
            const filterButtonsContainer = document.getElementById('newsFilterButtons');
            const sourceSelect = document.getElementById('newsSourceFilter');
            const countSpan = document.getElementById('newsTotalCount');
            if (!container) return;

            const allArticles = APP_DATA.news || [];
            if (countSpan) countSpan.textContent = allArticles.length;

            if (sourceSelect && sourceSelect.options.length <= 1 && allArticles.length) {
                const sources = [...new Set(allArticles.map(a => a.source).filter(Boolean))].sort();
                sourceSelect.innerHTML = `<option value="ALL">All Sources (${sources.length})</option>` +
                    sources.map(s => `<option value="${escHtml(s)}">${escHtml(s)}</option>`).join('');
            }

            const cats = ['ALL', ...new Set(allArticles.map(a => a.category).filter(Boolean))];
            if (filterButtonsContainer) {
                filterButtonsContainer.innerHTML = cats.map(c => {
                    const cnt = c === 'ALL' ? allArticles.length : allArticles.filter(a => a.category === c).length;
                    return `<button class="filter-btn ${c === currentNewsCategory ? 'active' : ''}" onclick="newsVisibleLimit=60; renderNews('${escJs(c)}')">${escHtml(c.toUpperCase())} (${cnt})</button>`;
                }).join('');
            }

            const q = (document.getElementById('newsSearchInput')?.value || '').trim().toLowerCase();
            const srcFilter = sourceSelect ? sourceSelect.value : 'ALL';

            const filtered = allArticles.filter(a => {
                if (currentNewsCategory !== 'ALL' && a.category !== currentNewsCategory) return false;
                if (srcFilter !== 'ALL' && a.source !== srcFilter) return false;
                if (q) {
                    const hay = `${a.title || ''} ${a.description || ''} ${a.source || ''} ${a.category || ''}`.toLowerCase();
                    if (!hay.includes(q)) return false;
                }
                return true;
            });

            if (!filtered.length) {
                container.innerHTML = `<div class="empty-state"><p>No matching news articles. Try clearing filters or click 'Refresh News Feed'.</p></div>`;
                const pag = document.getElementById('newsPaginationControls');
                if (pag) pag.innerHTML = '';
                return;
            }

            const visible = filtered.slice(0, newsVisibleLimit);
            container.innerHTML = visible.map(a => `
                <div class="intel-card">
                    <div class="intel-meta">
                        <span class="badge badge-category" style="color:var(--cyan); border-color:rgba(56,189,248,0.3);">${escHtml((a.category || 'News').toUpperCase())}</span>
                        <span>${escHtml(a.source)} · ${escHtml(a.published || '')}</span>
                    </div>
                    <a href="${escHtml(a.link)}" target="_blank" rel="noopener noreferrer" class="intel-title">${escHtml(a.title)}</a>
                    <p class="intel-desc">${escHtml(a.description || '')}</p>
                </div>
            `).join('');

            const pag = document.getElementById('newsPaginationControls');
            if (pag) {
                if (filtered.length > visible.length) {
                    pag.innerHTML = `
                        <p style="color:var(--text-muted); font-size:0.82rem; margin-bottom:8px;">Showing ${visible.length} of ${filtered.length} articles</p>
                        <button class="btn btn-secondary" onclick="renderNews(currentNewsCategory, ${newsVisibleLimit + 80})">Load +80 More</button>
                        <button class="btn btn-primary" onclick="renderNews(currentNewsCategory, ${filtered.length})">Show All (${filtered.length})</button>`;
                } else {
                    pag.innerHTML = `<p style="color:var(--text-muted); font-size:0.8rem;">Showing all ${filtered.length} real articles</p>`;
                }
            }
        }

        async function refreshNewsFeed() {
            const btn = document.getElementById('refreshNewsBtn');
            btn.disabled = true;
            btn.textContent = '⏳ Refreshing 13 RSS Feeds...';
            try {
                const res = await apiFetch('/api/refresh-news', { method: 'POST' });
                const data = await res.json();
                btn.disabled = false;
                btn.textContent = '🔄 Refresh News Feed';
                if (data.success) {
                    const sel = document.getElementById('newsSourceFilter');
                    if (sel) sel.innerHTML = '<option value="ALL">All Sources</option>';
                    showToast(data.message || "News feed updated", "success");
                    fetchNews();
                } else {
                    showToast(data.error || "Update failed", "error");
                }
            } catch(e) {
                btn.disabled = false;
                btn.textContent = '🔄 Refresh News Feed';
                showToast("Request error", "error");
            }
        }

        // Threat feeds view (ALL 5 feeds: URLhaus/OpenPhish, EmergingThreats+CINS, Feodo C2, SSLBL, CISA KEV)
        async function loadThreatFeedsView() {
            const container = document.getElementById('threatFeedsContainer');
            try {
                const res = await apiFetch('/api/threat-feeds');
                const data = await res.json();
                APP_DATA.threat_feeds = data.feeds || {};
                renderThreatFeedsContent(data.last_updated);
            } catch(e) {
                container.innerHTML = `<div class="empty-state"><p>Threat feeds not yet aggregated. Click 'Refresh All Threat Feeds' to fetch live data.</p></div>`;
            }
        }

        function setThreatCategory(cat) {
            activeThreatCategory = cat;
            threatsVisibleLimit = 100;
            renderThreatFeedsContent();
        }

        function renderThreatFeedsContent(lastUpdated) {
            const container = document.getElementById('threatFeedsContainer');
            const feeds = APP_DATA.threat_feeds || {};
            const urlhausItems = Array.isArray(feeds.urlhaus) ? feeds.urlhaus : [];
            const feodoItems = Array.isArray(feeds.feodotracker) ? feeds.feodotracker : [];
            const threatfoxItems = Array.isArray(feeds.threatfox) ? feeds.threatfox : [];
            const sslblItems = Array.isArray(feeds.sslbl) ? feeds.sslbl : [];
            const kevItems = Array.isArray(feeds.cisa_kev) ? feeds.cisa_kev : [];

            const combined = [];
            feodoItems.forEach(f => {
                const ip = f.ip || f.ip_address || '';
                combined.push({ 
                    kind: 'FEODO', 
                    badgeClass: 'badge-risk-high', 
                    badge: 'Feodo C2', 
                    indicator: ip, 
                    details: `${f.malware || 'Botnet C2'} · Port ${f.port || '?'} · ${f.status || 'online'}`, 
                    date: f.date_added || '', 
                    copyVal: ip, 
                    ipLookup: ip,
                    actionType: 'ip',
                    actionVal: ip,
                    actionTitle: 'Inspect IP in OSINT Investigator'
                });
            });
            kevItems.forEach(k => {
                combined.push({ 
                    kind: 'KEV', 
                    badgeClass: 'badge-risk-high', 
                    badge: 'CISA KEV', 
                    indicator: `${k.cve_id} (${k.vendor} ${k.product})`, 
                    details: `${k.name} — Ransomware: ${k.ransomware_use}`, 
                    date: k.date_added || '', 
                    copyVal: k.cve_id, 
                    ipLookup: '',
                    actionType: 'cve',
                    actionVal: k.cve_id,
                    actionTitle: 'Lookup CVE in NIST NVD'
                });
            });
            urlhausItems.forEach(u => {
                const targetUrl = u.url || '';
                combined.push({ 
                    kind: 'URL', 
                    badgeClass: 'badge-risk-medium', 
                    badge: 'Malware URL', 
                    indicator: targetUrl, 
                    details: `${u.threat || 'Malware / Phishing'} (${u.source || 'OpenPhish'})`, 
                    date: u.date_added || '', 
                    copyVal: targetUrl, 
                    ipLookup: '',
                    actionType: 'url',
                    actionVal: targetUrl,
                    actionTitle: 'Launch Deep Scan'
                });
            });
            threatfoxItems.forEach(t => {
                const ioc = t.ioc || '';
                const ip = ioc.split(':')[0];
                combined.push({ 
                    kind: 'IOC', 
                    badgeClass: 'badge-risk-medium', 
                    badge: 'Attacker IP', 
                    indicator: ioc, 
                    details: `${t.threat_type || 'Compromised Host'} · ${t.malware || ''}`, 
                    date: t.date_added || '', 
                    copyVal: ioc, 
                    ipLookup: ip,
                    actionType: 'ip',
                    actionVal: ip,
                    actionTitle: 'Inspect IP Reputation'
                });
            });
            sslblItems.forEach(s => {
                const hash = s.sha1_hash || '';
                combined.push({ 
                    kind: 'SSLBL', 
                    badgeClass: 'badge-category', 
                    badge: 'SSL Blacklist', 
                    indicator: hash, 
                    details: s.reason || 'Malicious SSL C2', 
                    date: s.date_added || '', 
                    copyVal: hash, 
                    ipLookup: '',
                    actionType: 'hash',
                    actionVal: hash,
                    actionTitle: 'Search Hash on VirusTotal'
                });
            });

            const q = (document.getElementById('threatSearchInput')?.value || '').trim().toLowerCase();
            const filtered = combined.filter(row => {
                if (activeThreatCategory !== 'ALL' && row.kind !== activeThreatCategory) return false;
                if (q) {
                    const hay = `${row.badge} ${row.indicator} ${row.details} ${row.date}`.toLowerCase();
                    if (!hay.includes(q)) return false;
                }
                return true;
            });

            const visible = filtered.slice(0, threatsVisibleLimit);

            // Preserve search focus if already rendered
            const prevInput = document.getElementById('threatSearchInput');
            const hadFocus = prevInput && document.activeElement === prevInput;
            const prevVal = prevInput ? prevInput.value : '';

            container.innerHTML = `
            <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap:12px; margin-bottom:16px;">
                <div class="metric-card" style="--accent-color:var(--red);">
                    <span class="metric-label">Malware / Phishing URLs</span>
                    <div class="metric-value">${urlhausItems.length}</div>
                    <span class="metric-sub">OpenPhish Live Feed</span>
                </div>
                <div class="metric-card" style="--accent-color:var(--purple);">
                    <span class="metric-label">Attacker &amp; C2 IPs</span>
                    <div class="metric-value">${threatfoxItems.length}</div>
                    <span class="metric-sub">Emerging Threats + CINS</span>
                </div>
                <div class="metric-card" style="--accent-color:var(--amber);">
                    <span class="metric-label">Feodo Botnet C2s</span>
                    <div class="metric-value">${feodoItems.length}</div>
                    <span class="metric-sub">Abuse.ch Feodo Tracker</span>
                </div>
                <div class="metric-card" style="--accent-color:var(--cyan);">
                    <span class="metric-label">Malicious SSL Certs</span>
                    <div class="metric-value">${sslblItems.length}</div>
                    <span class="metric-sub">Abuse.ch SSLBL</span>
                </div>
                <div class="metric-card" style="--accent-color:var(--red);">
                    <span class="metric-label">Exploited CVEs (KEV)</span>
                    <div class="metric-value">${kevItems.length}</div>
                    <span class="metric-sub">US-CERT / CISA</span>
                </div>
            </div>

            <div class="controls-toolbar" style="margin-bottom:14px;">
                <div class="search-row" style="margin-bottom:10px;">
                    <div class="search-box">
                        <span class="search-icon">🔍</span>
                        <input type="text" id="threatSearchInput" value="${escHtml(prevVal)}" placeholder="Search ${combined.length} indicators by IP, URL, CVE-ID, vendor, SHA1, or malware..." oninput="threatsVisibleLimit=100; renderThreatFeedsContent()">
                    </div>
                </div>
                <div class="status-filters">
                    <button class="filter-btn ${activeThreatCategory === 'ALL' ? 'active' : ''}" onclick="setThreatCategory('ALL')">All (${combined.length})</button>
                    <button class="filter-btn ${activeThreatCategory === 'URL' ? 'active' : ''}" onclick="setThreatCategory('URL')">Malware URLs (${urlhausItems.length})</button>
                    <button class="filter-btn ${activeThreatCategory === 'IOC' ? 'active' : ''}" onclick="setThreatCategory('IOC')">Attacker IPs (${threatfoxItems.length})</button>
                    <button class="filter-btn ${activeThreatCategory === 'FEODO' ? 'active' : ''}" onclick="setThreatCategory('FEODO')">Feodo C2 (${feodoItems.length})</button>
                    <button class="filter-btn ${activeThreatCategory === 'SSLBL' ? 'active' : ''}" onclick="setThreatCategory('SSLBL')">SSL Blacklist (${sslblItems.length})</button>
                    <button class="filter-btn ${activeThreatCategory === 'KEV' ? 'active' : ''}" onclick="setThreatCategory('KEV')">CISA KEV CVEs (${kevItems.length})</button>
                </div>
            </div>

            <div class="table-responsive">
                <table class="soc-table">
                    <thead>
                        <tr>
                            <th>Feed</th>
                            <th>Date</th>
                            <th>Indicator / Host / CVE / SHA1</th>
                            <th>Classification &amp; Context</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${visible.map(r => `
                            <tr>
                                <td><span class="badge ${r.badgeClass}">${escHtml(r.badge)}</span></td>
                                <td style="font-size:0.75rem; color:var(--text-muted); white-space:nowrap;">${escHtml(r.date)}</td>
                                <td style="font-family:var(--font-mono); font-size:0.78rem; color:var(--amber); word-break:break-all; max-width:380px;">${escHtml(r.indicator)}</td>
                                <td style="font-size:0.8rem;">${escHtml(r.details)}</td>
                                <td style="white-space:nowrap;">
                                    <button class="copy-btn" onclick="copyToClipboard('${escJs(r.copyVal)}', 'Indicator copied')" title="Copy to clipboard">📋</button>
                                    ${r.actionType === 'ip' ? `<button class="btn btn-secondary" style="font-size:0.7rem; padding:2px 7px; margin-left:4px;" onclick="investigateIpValue('${escJs(r.actionVal)}')" title="Inspect IP in OSINT Investigator">🛡️ Inspect</button>` : ''}
                                    ${r.actionType === 'url' ? `<button class="btn btn-secondary" style="font-size:0.7rem; padding:2px 7px; margin-left:4px;" onclick="setAndScan('${escJs(r.actionVal)}')" title="Launch Deep Scan on this URL">⚡ Scan</button>` : ''}
                                    ${r.actionType === 'cve' ? `<a class="btn btn-secondary" style="font-size:0.7rem; padding:2px 7px; margin-left:4px; text-decoration:none; display:inline-block;" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(r.actionVal)}" target="_blank" rel="noopener" title="View CVE details in NIST NVD">🔍 NIST NVD</a>` : ''}
                                    ${r.actionType === 'hash' ? `<a class="btn btn-secondary" style="font-size:0.7rem; padding:2px 7px; margin-left:4px; text-decoration:none; display:inline-block;" href="https://www.virustotal.com/gui/search/${encodeURIComponent(r.actionVal)}" target="_blank" rel="noopener" title="Search SHA1 certificate hash on VirusTotal">🔬 VirusTotal</a>` : ''}
                                </td>
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
            </div>
            <div style="margin-top:14px; text-align:center;">
                ${filtered.length > visible.length ? `
                    <p style="color:var(--text-muted); font-size:0.82rem; margin-bottom:8px;">Showing ${visible.length} of ${filtered.length} real indicators</p>
                    <button class="btn btn-secondary" onclick="threatsVisibleLimit+=200; renderThreatFeedsContent()">Load +200 More</button>
                    <button class="btn btn-primary" onclick="threatsVisibleLimit=${filtered.length}; renderThreatFeedsContent()">Show All (${filtered.length})</button>
                ` : `<p style="color:var(--text-muted); font-size:0.8rem;">Showing all ${filtered.length} indicators</p>`}
            </div>`;

            if (hadFocus) {
                const newInp = document.getElementById('threatSearchInput');
                if (newInp) { newInp.focus(); newInp.setSelectionRange(newInp.value.length, newInp.value.length); }
            }
        }

        async function refreshThreatFeeds(btn) {
            let orig = '';
            if (btn) { orig = btn.innerHTML; btn.disabled = true; btn.innerHTML = '⏳ Fetching 5 Live Feeds...'; }
            showToast("Fetching live feeds (OpenPhish, Emerging Threats, CINS Army, Abuse.ch, CISA KEV)...", "info");
            try {
                const res = await apiFetch('/api/refresh-threat-feeds', { method: 'POST' });
                const data = await res.json();
                if (data.success) {
                    showToast(`Refreshed ${data.total_threats || ''} real threat indicators!`, "success");
                    loadThreatFeedsView();
                } else {
                    showToast("Failed to refresh threat feeds", "error");
                }
            } catch(e) {
                showToast("Request error", "error");
            } finally {
                if (btn) { btn.disabled = false; btn.innerHTML = orig; }
            }
        }

        async function loadTrendsView() {
            const container = document.getElementById('trendsContainer');
            try {
                const res = await apiFetch('/api/trends');
                cachedTrendsData = await res.json();
                trendsVisibleLimit = 100;
                renderTrendsContent();
            } catch(e) {
                container.innerHTML = `<div class="empty-state"><p>Error loading trends.</p></div>`;
            }
        }

        function renderTrendsContent() {
            const container = document.getElementById('trendsContainer');
            const data = cachedTrendsData || {};
            const uptimes = data.uptime_history || {};
            const changes = data.change_history || {};
            const sum = data.summary || {};
            const allKeys = Object.keys(uptimes);

            if (!allKeys.length) {
                container.innerHTML = `<div class="empty-state"><p>Historical uptime history is accumulating. Run a full scan to generate stability data.</p></div>`;
                return;
            }

            const prevSearch = document.getElementById('trendsSearchInput')?.value || '';
            const hadFocus = document.getElementById('trendsSearchInput') === document.activeElement;
            const sortBy = document.getElementById('trendsSortSelect')?.value || 'checks_desc';

            let rows = allKeys.map(k => {
                const u = uptimes[k] || {};
                const ch = changes[k] || {};
                return {
                    name: k,
                    uptime: Number(u.uptime_24h || 0),
                    checks: u.checks || [],
                    changeCount: (ch.changes || []).length,
                    lastChanged: ch.last_changed ? ch.last_changed.slice(0, 16).replace('T', ' ') : '-',
                };
            });

            if (prevSearch.trim()) {
                const q = prevSearch.trim().toLowerCase();
                rows = rows.filter(r => r.name.toLowerCase().includes(q));
            }

            if (sortBy === 'uptime_desc') rows.sort((a, b) => b.uptime - a.uptime);
            else if (sortBy === 'uptime_asc') rows.sort((a, b) => a.uptime - b.uptime);
            else if (sortBy === 'checks_desc') rows.sort((a, b) => (b.checks.length - a.checks.length) || (b.uptime - a.uptime));
            else if (sortBy === 'name_asc') rows.sort((a, b) => a.name.localeCompare(b.name));

            const visible = rows.slice(0, trendsVisibleLimit);

            container.innerHTML = `
            <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap:12px; margin-bottom:16px;">
                <div class="metric-card" style="--accent-color:var(--cyan);">
                    <span class="metric-label">Tracked Targets</span>
                    <div class="metric-value">${sum.total_tracked || allKeys.length}</div>
                    <span class="metric-sub">Full Historical Window</span>
                </div>
                <div class="metric-card" style="--accent-color:var(--green);">
                    <span class="metric-label">Avg Fleet Stability</span>
                    <div class="metric-value">${sum.avg_uptime || 0}%</div>
                    <span class="metric-sub">Across All Checks</span>
                </div>
                <div class="metric-card" style="--accent-color:var(--green);">
                    <span class="metric-label">High Stability (&gt;75%)</span>
                    <div class="metric-value">${sum.high_stability || 0}</div>
                    <span class="metric-sub">Reliable Services</span>
                </div>
                <div class="metric-card" style="--accent-color:var(--red);">
                    <span class="metric-label">Volatile / Down (&le;25%)</span>
                    <div class="metric-value">${sum.volatile_count || 0}</div>
                    <span class="metric-sub">Intermittent or Seized</span>
                </div>
                <div class="metric-card" style="--accent-color:var(--amber);">
                    <span class="metric-label">Content Hash Changes</span>
                    <div class="metric-value">${sum.total_changes || Object.keys(changes).length}</div>
                    <span class="metric-sub">DOM / Payload Updates</span>
                </div>
            </div>

            <div class="controls-toolbar" style="margin-bottom:14px;">
                <div class="search-row">
                    <div class="search-box">
                        <span class="search-icon">🔍</span>
                        <input type="text" id="trendsSearchInput" value="${escHtml(prevSearch)}" placeholder="Search ${allKeys.length} tracked targets by name..." oninput="trendsVisibleLimit=100; renderTrendsContent()">
                    </div>
                    <select id="trendsSortSelect" class="form-control" style="width:auto; min-width:200px;" onchange="renderTrendsContent()">
                        <option value="checks_desc" ${sortBy === 'checks_desc' ? 'selected' : ''}>Sort: Most Checks First</option>
                        <option value="uptime_desc" ${sortBy === 'uptime_desc' ? 'selected' : ''}>Sort: Highest Uptime</option>
                        <option value="uptime_asc" ${sortBy === 'uptime_asc' ? 'selected' : ''}>Sort: Lowest Uptime</option>
                        <option value="name_asc" ${sortBy === 'name_asc' ? 'selected' : ''}>Sort: Name A-Z</option>
                    </select>
                </div>
            </div>

            <div class="table-responsive">
                <table class="soc-table">
                    <thead>
                        <tr>
                            <th>Target Name</th>
                            <th>24h Uptime</th>
                            <th>Recent Check Timeline</th>
                            <th>Total Checks</th>
                            <th>Hash Changes</th>
                            <th>Health Assessment</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${visible.map(r => {
                            const val = r.uptime;
                            const color = val > 75 ? 'var(--green)' : (val > 25 ? 'var(--amber)' : 'var(--red)');
                            const dots = r.checks.slice(-15).map(c => `<span class="spark-dot ${c.up ? 'spark-up' : 'spark-down'}"></span>`).join('');
                            const assessment = val > 75 ? 'HIGH STABILITY' : (val > 25 ? 'INTERMITTENT' : 'VOLATILE / OFFLINE');
                            const badgeCls = val > 75 ? 'badge-risk-low' : (val > 25 ? 'badge-risk-medium' : 'badge-risk-high');
                            return `
                            <tr>
                                <td style="font-weight:600; color:var(--text-primary);">${escHtml(r.name)}</td>
                                <td>
                                    <div style="display:flex; align-items:center; gap:8px;">
                                        <strong style="color:${color}; min-width:48px;">${val}%</strong>
                                        <div style="width:70px; height:6px; background:var(--bg-elevated); border-radius:4px; overflow:hidden;">
                                            <div style="width:${val}%; height:100%; background:${color};"></div>
                                        </div>
                                    </div>
                                </td>
                                <td><div class="sparkline-dots">${dots || '-'}</div></td>
                                <td>${r.checks.length}</td>
                                <td>${r.changeCount > 0 ? `<span style="color:var(--amber)">${r.changeCount} (${escHtml(r.lastChanged)})</span>` : escHtml(r.lastChanged)}</td>
                                <td><span class="badge ${badgeCls}">${assessment}</span></td>
                            </tr>`;
                        }).join('')}
                    </tbody>
                </table>
            </div>
            <div style="margin-top:14px; text-align:center;">
                ${rows.length > visible.length ? `
                    <p style="color:var(--text-muted); font-size:0.82rem; margin-bottom:8px;">Showing ${visible.length} of ${rows.length} tracked targets</p>
                    <button class="btn btn-secondary" onclick="trendsVisibleLimit+=150; renderTrendsContent()">Load +150 More</button>
                    <button class="btn btn-primary" onclick="trendsVisibleLimit=${rows.length}; renderTrendsContent()">Show All (${rows.length})</button>
                ` : `<p style="color:var(--text-muted); font-size:0.8rem;">Showing all ${rows.length} tracked targets</p>`}
            </div>`;

            if (hadFocus) {
                const ni = document.getElementById('trendsSearchInput');
                if (ni) { ni.focus(); ni.setSelectionRange(ni.value.length, ni.value.length); }
            }
        }
    </script>
</body>
</html>
"""
    return html

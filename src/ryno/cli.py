#!/usr/bin/env python3
"""Ryno CLI — run the vulnerability discovery pipeline."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


def cmd_models(args):
    """List available LLM models based on configured API keys."""
    from kiss.core.models.model_info import MODEL_INFO, get_available_models

    available = get_available_models()

    if not available:
        print("No models available — no API keys configured.")
        print()
        print("Set at least one:")
        print("  export ANTHROPIC_API_KEY=sk-ant-...")
        print("  export OPENAI_API_KEY=sk-...")
        print("  export GEMINI_API_KEY=AI...")
        print("  export OPENROUTER_API_KEY=sk-or-...")
        print("  export TOGETHER_API_KEY=...")
        print("  export MINIMAX_API_KEY=...")
        sys.exit(1)

    # Apply provider filter
    if args.provider:
        p = args.provider.lower()
        provider_prefixes = {
            "anthropic": ("claude-",),
            "openai": ("gpt-", "o1", "o3", "o4", "computer-use"),
            "google": ("gemini-",),
            "gemini": ("gemini-",),
            "openrouter": ("openrouter/",),
            "together": (
                "meta-llama/", "Qwen/", "deepseek-ai/", "mistralai/",
                "deepcogito/", "google/gemma", "moonshotai/", "nvidia/",
                "zai-org/", "openai/gpt-oss", "arcee-ai/", "MiniMaxAI/",
                "essentialai/", "BAAI/", "intfloat/",
            ),
            "minimax": ("minimax-",),
            "codex": ("codex/",),
            "claude-code": ("cc/",),
        }
        prefixes = provider_prefixes.get(p)
        if prefixes is None:
            print(f"Unknown provider: {args.provider}")
            print(f"Known: {', '.join(sorted(provider_prefixes))}")
            sys.exit(1)
        available = [m for m in available if any(m.startswith(px) for px in prefixes)]

    # Apply function-calling filter
    if args.fc_only:
        available = [m for m in available if MODEL_INFO[m].is_function_calling_supported]

    if not available:
        print("No models match the filters.")
        sys.exit(1)

    # Print as formatted table
    header = f"{'Model':<58} {'Context':>9} {'In $/M':>7} {'Out $/M':>8} {'FC':>3}"
    print(header)
    print("─" * len(header))
    for name in available:
        info = MODEL_INFO[name]
        ctx = f"{info.context_length:,}"
        fc = "✓" if info.is_function_calling_supported else "✗"
        print(f"{name:<58} {ctx:>9} {info.input_price_per_1M:>7.2f} {info.output_price_per_1M:>8.2f} {fc:>3}")

    print(f"\n{len(available)} model(s) available")


def cmd_scan(args):
    """Run the full pipeline."""
    from ryno.pipeline import main as pipeline_main
    pipeline_main(args.config, from_stage=args.from_stage)


def main():
    parser = argparse.ArgumentParser(
        description="🦏 Ryno — Multi-Agent Vulnerability Discovery Pipeline"
    )
    sub = parser.add_subparsers(dest="command")

    # ryno scan
    scan_p = sub.add_parser("scan", help="Run the full pipeline (stages 0+1 for now)")
    scan_p.add_argument("--config", required=True, help="Path to ryno.yaml")
    scan_p.add_argument("--no-resume", action="store_true", help="Ignore existing outputs")
    scan_p.add_argument(
        "--from-stage", type=int, default=0, metavar="N",
        help="Start pipeline at stage N, skipping all earlier stages (0=default)",
    )

    # ryno models
    models_p = sub.add_parser("models", help="List available LLM models")
    models_p.add_argument(
        "--provider", "-p",
        help="Filter by provider (anthropic, openai, google, openrouter, together, minimax, codex, claude-code)",
    )
    models_p.add_argument(
        "--fc-only",
        action="store_true",
        help="Show only models with reliable function calling",
    )

    args = parser.parse_args()

    if args.command == "scan":
        cmd_scan(args)
    elif args.command == "models":
        cmd_models(args)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()

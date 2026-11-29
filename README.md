# SkyTeam AI OS

SkyTeam AI OS is a specialized operating system and autonomous appliance architecture designed to run lightweight Large Language Models (LLMs) on low-power, commodity CPU hardware without requiring dedicated GPUs.

---

## Key Objectives

1. **Bare-Metal & Lightweight Architecture**: Eliminate conventional operating system overhead, memory fragmentation, and background service contention by dedicating hardware resources directly to matrix and tensor computation.
2. **Hardware-Agnostic CPU Acceleration**: Exploit CPU vector extensions (AVX2, AVX-512, SSE4, and ARM NEON/SVE) via modular assembly routines to maximize memory bandwidth utilization (inspired by bare-metal `llm.asm` GEMV pipelines).
3. **Low-Resource Appliance Deployment**: Enable older PCs, budget laptops, and edge devices to serve as standalone, low-latency AI inference nodes.
4. **Autonomous Local Security & Development Agent**: Built-in CLI agent (`skyteam-agent`) powered by local Ollama models (`jack:latest` and `jack-fast`), armed with all 86 Claude-BugHunter security skills.

---

## System Architecture

```
skyteam-ai-os/
├── src/
│   ├── boot/            # Minimal multiboot entry & real-mode bootstrap
│   ├── kernel/          # Page tables (2MB huge pages), APIC/SMP core init
│   ├── core_inference/  # INT8 GEMV vector kernels (AVX2 / ARM NEON)
│   └── appliance/       # Local agent & diagnostic daemon (skyteam_agent.py)
├── docs/                # Architecture, hardware matrix, and model guides
├── scripts/             # Toolchain, export, and boot image builders
└── README.md
```

---

## SkyTeam Autonomous Agent (`skyteam-agent`)

The appliance layer includes an autonomous developer and security agent designed to build, maintain, diagnostic-test, and defensively audit the OS components.

### Core Capabilities

- **Human-in-the-Loop Confirmation**: The agent actively proposes essential diagnostic, test, and build commands (like Antigravity / Claude-BugHunter) and **always prompts the operator for confirmation** before executing terminal commands (`[?] Agent proposes essential command: $ <cmd>. Run this command? [Y/n/edit]: `).
- **All 86 Claude-BugHunter Skills**: Integrates the complete Master Security Matrix and the **7-Question Gate** to eliminate false-positive hygiene noise and focus exclusively on real, impact-demonstrated issues.
- **Local CPU Optimization**: Tuned for CPU execution with token streaming, loop detection, and automatic fallback from heavy models (`jack:latest`) to fast models (`jack-fast` / `qwen2.5:0.5b`).

### CLI Usage

```bash
# 1. Check system, git, and model status
skyteam-agent status

# 2. Run interactive autonomous task (prompts before running essential commands)
skyteam-agent "inspect git status and run tests"

# 3. Auto-approve commands (-y / --yes)
skyteam-agent -y "check repository status"

# 4. Direct source code security audit (armed with Claude-BugHunter matrix)
skyteam-agent audit src/appliance/skyteam_agent.py

# 5. Specialized skill audit (e.g. hunt-rce, hunt-idor, hunt-auth-bypass)
skyteam-agent --skill hunt-rce audit src/appliance/skyteam_agent.py

# 6. Specify target Ollama model (default: jack-fast, or jack:latest)
skyteam-agent --model jack:latest "audit kernel initialization logic"

# 7. Launch interactive REPL
skyteam-agent
```

---

## License

This project is licensed under the MIT License.

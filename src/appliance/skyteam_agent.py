#!/usr/bin/env python3
"""
skyteam_agent.py — Autonomous, Stable Local Developer & Security Agent for SkyTeam AI OS.
Powered by local Ollama models (JACK / JACK-Fast) and armed with all 86 Claude-BugHunter skills.
Features human-in-the-loop interactive confirmation for essential system commands.
"""

import sys
import os
import json
import subprocess
import argparse
import socket
import re
import urllib.request
import urllib.error
from pathlib import Path

DEFAULT_MODEL = os.environ.get("SKYTEAM_MODEL", "jack-fast")
FALLBACK_MODEL = "jack-fast"
OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")
WORKSPACE_DIR = os.environ.get("SKYTEAM_DIR", str(Path(__file__).resolve().parent.parent.parent))
SKILLS_DIR = "/home/kali/Claude-BugHunter/skills"
MASTER_PROMPT_FILE = "/home/kali/Claude-BugHunter/prompts/master_all_skills_prompt.md"

def load_skill(skill_name: str = "all") -> str:
    """Load Claude-BugHunter specialized skills or master matrix."""
    if not skill_name:
        return ""
    s = skill_name.strip().lower()
    if s in ("all", "master", "full"):
        if os.path.exists(MASTER_PROMPT_FILE):
            try:
                with open(MASTER_PROMPT_FILE, "r", encoding="utf-8") as f:
                    return f"\n=== [CLAUDE-BUGHUNTER ALL-86-SKILLS MASTER MATRIX & 7-QUESTION GATE] ===\n{f.read()[:3500]}\n"
            except Exception:
                pass

    # Search for specific skill in SKILLS_DIR
    if os.path.exists(SKILLS_DIR):
        candidates = [s, f"hunt-{s}", f"hunt_{s}", f"bb-{s}"]
        for c in candidates:
            p = os.path.join(SKILLS_DIR, c, "SKILL.md")
            if os.path.exists(p):
                try:
                    with open(p, "r", encoding="utf-8") as f:
                        return f"\n=== [ACTIVE SPECIALIZED SKILL: {c.upper()}] ===\n{f.read()[:3000]}\n"
                except Exception:
                    pass

        # Substring search
        for entry in sorted(os.listdir(SKILLS_DIR)):
            if s in entry.lower():
                p = os.path.join(SKILLS_DIR, entry, "SKILL.md")
                if os.path.exists(p):
                    try:
                        with open(p, "r", encoding="utf-8") as f:
                            return f"\n=== [ACTIVE SPECIALIZED SKILL: {entry.upper()}] ===\n{f.read()[:3000]}\n"
                    except Exception:
                        pass
    return ""

def get_system_prompt(skill_name: str = "all") -> str:
    """Construct full agent system prompt with 86 Claude-BugHunter skills and tool definitions."""
    prompt = """You are SkyTeam Agent, an autonomous developer and senior application security engineer for SkyTeam AI OS, powered by JACK and armed with all 86 Claude-BugHunter security skills.
Your mission is to help build, maintain, optimize, test, and defensively audit the SkyTeam AI OS kernel, SIMD inference engines, drivers, and appliances.

You have access to tools that can inspect files, run essential diagnostic and build commands, and audit security posture.
When you need to execute a tool, output a JSON block wrapped in ```tool and ``` like this:

```tool
{
  "name": "run_command",
  "args": {"command": "git status"}
}
```

Available Tools:
1. "run_command": Run essential diagnostic, build, test, or git commands (args: {"command": "string"}). NOTE: The system will ALWAYS ask the operator for confirmation before executing any terminal command.
2. "read_file": Read source code or documentation from a file path (args: {"path": "string"}). Always use this for inspecting code or text files.
3. "write_file": Write or update a file in the workspace (args: {"path": "string", "content": "string"}).
4. "inspect_endpoint": Non-destructive HTTP inspection of a web URL starting with http:// or https:// (args: {"url": "string"}).

CORE WORKFLOW:
- Always propose essential testing and diagnostic commands (e.g. checking git status, running tests, inspecting source) to gather real evidence before making conclusions.
- Apply Claude-BugHunter's 7-Question Gate: Focus strictly on real, impact-demonstrated issues (not theoretical hygiene).
- When you have finished or have gathered enough information, do NOT output a ```tool``` block. Provide your final technical report and recommendations directly.
"""
    skill_content = load_skill(skill_name)
    if skill_content:
        prompt += f"\n{skill_content}"
    return prompt

def execute_tool(tool_name: str, args: dict, auto_approve: bool = False) -> str:
    """Execute local tools safely, asking human confirmation before essential commands."""
    # Aliases
    if tool_name in ("git_status", "git"):
        tool_name = "run_command"
        args = {"command": "git status" if tool_name == "git_status" else args.get("command", "git status")}
    elif tool_name in ("read", "cat"):
        tool_name = "read_file"

    if tool_name == "run_command":
        cmd = args.get("command", "").strip()
        if not cmd:
            return "Error: Empty command."
        forbidden = ["rm -rf /", "mkfs", "dd if=/dev/zero", ":(){ :|:& };:"]
        if any(f in cmd for f in forbidden):
            return "Error: Command rejected by safety policy."

        # Interactive human-in-the-loop confirmation
        if not auto_approve:
            print(f"\n[?] Agent proposes essential command:\n    $ {cmd}")
            try:
                choice = input("    Run this command? [Y/n/edit]: ").strip()
                if choice.lower() in ("n", "no"):
                    return "User declined to execute this command. Proceed with other analysis or recommendations."
                elif choice and choice.lower() not in ("y", "yes"):
                    cmd = choice
                    print(f"[*] Running custom command: $ {cmd}")
            except (KeyboardInterrupt, EOFError):
                return "User aborted command execution."

        try:
            p = subprocess.run(
                cmd,
                shell=True,
                cwd=WORKSPACE_DIR,
                capture_output=True,
                text=True,
                timeout=60
            )
            out = p.stdout.strip()
            err = p.stderr.strip()
            res = []
            if out:
                res.append(f"STDOUT:\n{out[:2500]}")
            if err:
                res.append(f"STDERR:\n{err[:1000]}")
            return "\n".join(res) if res else "Command finished with empty output."
        except subprocess.TimeoutExpired:
            return "Error: Command timed out after 60 seconds."
        except Exception as e:
            return f"Error executing command: {e}"

    elif tool_name == "read_file":
        path = args.get("path", "").strip()
        p = Path(WORKSPACE_DIR) / path if not os.path.isabs(path) else Path(path)
        if not p.exists():
            return f"Error: File not found: {path}"
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
            if len(content) > 2500:
                return content[:2500] + f"\n... [Truncated: {len(content) - 2500} bytes remaining]"
            return content
        except Exception as e:
            return f"Error reading file: {e}"

    elif tool_name == "write_file":
        path = args.get("path", "").strip()
        content = args.get("content", "")
        p = Path(WORKSPACE_DIR) / path if not os.path.isabs(path) else Path(path)
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write(content)
            return f"Success: File written ({len(content)} bytes) at {path}"
        except Exception as e:
            return f"Error writing file: {e}"

    elif tool_name == "inspect_endpoint":
        url = args.get("url", "").strip()
        if not (url.startswith("http://") or url.startswith("https://")):
            url = "http://" + url
        try:
            import ssl
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            req = urllib.request.Request(url, headers={"User-Agent": "SkyTeam-Agent/1.0"})
            with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
                headers = dict(resp.headers)
                body = resp.read(1024).decode("utf-8", errors="replace")
                return f"HTTP {resp.status}\nHeaders: {json.dumps(headers, indent=2)}\nBody Preview: {body}"
        except urllib.error.HTTPError as e:
            return f"HTTP {e.code}\nHeaders: {dict(e.headers)}\nBody: {e.read(1024).decode('utf-8', errors='replace')}"
        except Exception as e:
            return f"Network error: {e}"

    return f"Error: Unknown tool '{tool_name}'."

def chat_ollama(messages: list, model: str = DEFAULT_MODEL, print_live: bool = False, timeout_sec: int = 180) -> str:
    """Send conversation messages to local Ollama API with streaming to prevent socket timeouts."""
    url = f"{OLLAMA_HOST}/api/chat"
    # Tune context size based on model weight to protect CPU throughput
    ctx_size = 2048 if ("7b" in model.lower() or "jack:latest" in model.lower()) else 3072
    payload = {
        "model": model,
        "messages": messages,
        "stream": True,
        "options": {
            "temperature": 0.2,
            "top_p": 0.9,
            "num_predict": 1024,
            "num_ctx": ctx_size,
            "num_thread": 6
        }
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"}
    )
    tokens = []
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            for line in resp:
                if not line:
                    continue
                try:
                    chunk = json.loads(line.decode("utf-8"))
                    msg = chunk.get("message", {})
                    token = msg.get("content", "")
                    if token:
                        tokens.append(token)
                        if print_live:
                            sys.stdout.write(token)
                            sys.stdout.flush()
                    if chunk.get("done", False):
                        break
                except json.JSONDecodeError:
                    continue
        if print_live and tokens:
            sys.stdout.write("\n")
            sys.stdout.flush()
        return "".join(tokens)
    except (TimeoutError, socket.timeout, urllib.error.URLError) as e:
        # Graceful timeout fallback
        print(f"\n[!] Timeout/Network warning with '{model}': {e}")
        if model != FALLBACK_MODEL:
            print(f"[+] Automatically falling back to fast CPU model '{FALLBACK_MODEL}'...")
            return chat_ollama(messages, model=FALLBACK_MODEL, print_live=print_live, timeout_sec=60)
        return f"Error: Model communication timed out: {e}"
    except Exception as e:
        return f"Error: {e}"

def extract_tool_call(response_text: str):
    """Extract ```tool ... ``` JSON blocks or { "name": ..., "args": ... } from model response."""
    m = re.search(r"```tool\s*([\s\S]*?)\s*```", response_text)
    if m:
        try:
            data = json.loads(m.group(1).strip())
            if isinstance(data, dict) and "name" in data and "args" in data:
                return data["name"], data["args"]
        except json.JSONDecodeError:
            pass

    # Fallback pattern for raw json output
    m2 = re.search(r'\{\s*"name"\s*:\s*"([^"]+)"\s*,\s*"args"\s*:\s*(\{[\s\S]*?\})\s*\}', response_text)
    if m2:
        try:
            t_name = m2.group(1)
            t_args = json.loads(m2.group(2))
            return t_name, t_args
        except Exception:
            pass

    return None, None

def run_agent_loop(user_task: str, model: str = DEFAULT_MODEL, max_steps: int = 5, auto_approve: bool = False, skill: str = "all"):
    """Execute autonomous tool-augmented loop with human confirmation and loop detection."""
    print(f"\n[*] SkyTeam Agent starting task: '{user_task}'")
    print(f"[*] Engine: {model} | Skill: {skill} | Workspace: {WORKSPACE_DIR}\n")

    system_prompt = get_system_prompt(skill_name=skill)
    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_task}
    ]

    executed_tools = set()

    for step in range(1, max_steps + 1):
        print(f"[*] Thinking (step {step}/{max_steps})...")
        reply = chat_ollama(messages, model=model, print_live=False, timeout_sec=180)

        if not reply or reply.startswith("Error"):
            print(f"[Agent]: {reply}")
            return

        tool_name, tool_args = extract_tool_call(reply)
        if not tool_name:
            # Model gave final answer directly
            print(f"\n[Agent]:\n{reply.strip()}\n")
            return

        tool_sig = (tool_name, json.dumps(tool_args, sort_keys=True))
        if tool_sig in executed_tools:
            print(f"[*] Loop detected: Tool '{tool_name}' was already called with same args. Concluding task.")
            break
        executed_tools.add(tool_sig)

        print(f"[Step {step}] Tool requested: {tool_name} with {tool_args}")
        tool_result = execute_tool(tool_name, tool_args, auto_approve=auto_approve)
        print(f"[Step {step} Output]:\n{tool_result[:300]}...\n")

        messages.append({"role": "assistant", "content": reply})
        messages.append({
            "role": "user",
            "content": f"[Tool Result for {tool_name}]:\n{tool_result}\n\nBased on this result, answer the user or take the next step. Do not repeat the same tool."
        })

    print("[*] Formulating final response...")
    final_reply = chat_ollama(messages, model=model, print_live=True, timeout_sec=120)
    if not final_reply or final_reply.startswith("```tool"):
        print("\n[Agent]: Task complete. Analysis finished.")

def cmd_direct_audit(file_path: str, model: str = DEFAULT_MODEL, skill: str = "all"):
    """Direct source code security audit powered by JACK and Claude-BugHunter."""
    p = Path(WORKSPACE_DIR) / file_path if not os.path.isabs(file_path) else Path(file_path)
    if not p.exists():
        print(f"[!] File not found: {file_path}")
        return
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            code = f.read()
    except Exception as e:
        print(f"[!] Error reading file: {e}")
        return

    preview = code[:3000]
    prompt = f"""Audit the following source code ({file_path}) for security vulnerabilities:
---
{preview}
---
Provide a comprehensive security review:
1. Vulnerabilities identified (e.g. command injection, path traversal, unsafe shell execution, input validation gaps)
2. Affected code lines & severity (Critical / High / Medium / Low)
3. 7-Question Gate evaluation: Impact assessment and false-positive elimination
4. Concrete defensive remediations and secure code fixes
"""
    print(f"[*] Auditing {file_path} with JACK ({model}) [Skill: {skill}]...\n")
    system_prompt = f"""You are JACK, senior application security engineer and code auditor for SkyTeam AI OS, armed with all 86 Claude-BugHunter skills.
Perform an in-depth source code security audit. Do not invoke tools; output your complete security findings and recommendations directly in markdown.
{load_skill(skill_name=skill)}
"""
    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": prompt}
    ]
    chat_ollama(messages, model=model, print_live=True, timeout_sec=180)

def cmd_status():
    """Print system diagnostics and repo status."""
    print("=================================================================")
    print("               SkyTeam AI OS Diagnostic Status                   ")
    print("=================================================================")
    print(f"Workspace: {WORKSPACE_DIR}")
    print(f"Default Model: {DEFAULT_MODEL}")
    print(f"Ollama Endpoint: {OLLAMA_HOST}\n")

    # Git status
    try:
        p = subprocess.run("git status -s", shell=True, cwd=WORKSPACE_DIR, capture_output=True, text=True)
        print("[Git Status]")
        print(p.stdout.strip() if p.stdout.strip() else "Working tree clean.")
    except Exception as e:
        print(f"[Git Status]: {e}")

    # Available Skills count
    if os.path.exists(SKILLS_DIR):
        skills_count = len(os.listdir(SKILLS_DIR))
        print(f"\n[Claude-BugHunter Skills]: {skills_count} specialized offensive skills loaded from {SKILLS_DIR}")

    # Models
    try:
        req = urllib.request.Request(f"{OLLAMA_HOST}/api/tags")
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode())
            names = [m.get("name") for m in data.get("models", [])]
            print(f"\n[Available Local Models ({len(names)})]:")
            print("  " + ", ".join(names))
    except Exception:
        print("\n[Ollama]: Could not reach Ollama server (make sure 'ollama serve' is running).")
    print()

def interactive_repl(model: str = DEFAULT_MODEL, auto_approve: bool = False, skill: str = "all"):
    """Interactive CLI REPL for SkyTeam AI OS Agent."""
    print("=================================================================")
    print(f"       SkyTeam AI OS Autonomous Agent (Model: {model})          ")
    print("=================================================================")
    print("Available Commands:")
    print("  audit <file>      -> Run direct security audit on a source file")
    print("  status            -> View system, git, and model status")
    print("  <any prompt>      -> Autonomous task execution")
    print("  exit              -> Quit\n")

    while True:
        try:
            task = input("skyteam-agent> ").strip()
            if not task:
                continue
            if task.lower() in ("exit", "quit"):
                break
            if task.lower() == "status":
                cmd_status()
                continue
            if task.lower().startswith("audit "):
                target_file = task[6:].strip()
                cmd_direct_audit(target_file, model=model, skill=skill)
                continue

            run_agent_loop(task, model=model, auto_approve=auto_approve, skill=skill)
        except (KeyboardInterrupt, EOFError):
            print("\nExiting.")
            break

def main():
    # Pre-parse flags to allow natural ordering like:
    # skyteam-agent --model jack:latest "audit src/appliance/skyteam_agent.py"
    # skyteam-agent -y "check git status"
    parser = argparse.ArgumentParser(description="SkyTeam AI OS Autonomous Local Agent")
    parser.add_argument("--model", "-m", default=DEFAULT_MODEL, help=f"Ollama model (default: {DEFAULT_MODEL}, or jack:latest)")
    parser.add_argument("--skill", "-s", default="all", help="Claude-BugHunter skill (default: 'all' for master matrix, or e.g. hunt-rce, hunt-idor)")
    parser.add_argument("--yes", "-y", action="store_true", help="Auto-approve essential commands without prompting")
    
    subparsers = parser.add_subparsers(dest="subcommand")

    # audit subcommand
    p_aud = subparsers.add_parser("audit", help="Audit a source code file for security")
    p_aud.add_argument("file", help="Path to file to audit")

    # status subcommand
    subparsers.add_parser("status", help="Show system and repository status")

    # run subcommand
    p_run = subparsers.add_parser("run", help="Run an autonomous task")
    p_run.add_argument("task", nargs="+", help="Task description")

    # Separate known flags from positional task
    # If the user passed arguments that don't match subcommands, treat as 'run'
    raw_args = sys.argv[1:]
    
    # Check if there are arguments and none of the non-flag args is a known subcommand
    non_flags = []
    i = 0
    while i < len(raw_args):
        arg = raw_args[i]
        if arg in ("--model", "-m", "--skill", "-s"):
            i += 2
            continue
        if arg in ("--yes", "-y", "-h", "--help"):
            i += 1
            continue
        non_flags.append((i, arg))
        i += 1

    if non_flags:
        first_non_flag_idx, first_non_flag = non_flags[0]
        if first_non_flag not in ("audit", "status", "run"):
            # Insert 'run' right before the first non-flag positional argument
            raw_args.insert(first_non_flag_idx, "run")

    args = parser.parse_args(raw_args)

    if args.subcommand == "audit":
        cmd_direct_audit(args.file, model=args.model, skill=args.skill)
    elif args.subcommand == "status":
        cmd_status()
    elif args.subcommand == "run":
        task_str = " ".join(args.task)
        if task_str.lower().startswith("audit "):
            cmd_direct_audit(task_str[6:].strip(), model=args.model, skill=args.skill)
        else:
            run_agent_loop(task_str, model=args.model, auto_approve=args.yes, skill=args.skill)
    else:
        interactive_repl(model=args.model, auto_approve=args.yes, skill=args.skill)

if __name__ == "__main__":
    main()

"""
Operator Console — the red team operator's interface.

Built with:
- Click: CLI argument parsing and command structure
- Rich: pretty-printed tables, panels, and coloured output

The console communicates with the team server over HTTP using
the operator API key. All communication with implants is handled
server-side — the console never talks to implants directly.
"""

import time
import click
import requests
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich import box
from datetime import datetime

# ── CONFIGURATION ─────────────────────────────────────────────────────────────
SERVER_URL   = "http://127.0.0.1:8443"
API_KEY      = ""   # Set this to the key printed by the server on startup

rich_console = Console()


def server_request(method: str, endpoint: str, **kwargs) -> dict | None:
    """
    Make an authenticated request to the team server.
    Returns parsed JSON on success, None on failure.
    """
    url = f"{SERVER_URL}{endpoint}"
    headers = {"X-API-Key": API_KEY}
    
    try:
        resp = getattr(requests, method)(
            url,
            headers=headers,
            timeout=10,
            **kwargs
        )
        resp.raise_for_status()
        return resp.json()
    except requests.exceptions.ConnectionError:
        rich_console.print("[red][-] Cannot connect to team server[/red]")
        return None
    except requests.exceptions.HTTPError as e:
        rich_console.print(f"[red][-] Server error: {e}[/red]")
        return None
    except Exception as e:
        rich_console.print(f"[red][-] Request failed: {e}[/red]")
        return None


def format_time_ago(iso_timestamp: str) -> str:
    """Convert ISO timestamp to human-readable 'X minutes ago' format."""
    if not iso_timestamp:
        return "never"
    dt = datetime.fromisoformat(iso_timestamp)
    diff = datetime.now() - dt
    seconds = int(diff.total_seconds())
    if seconds < 60:
        return f"{seconds}s ago"
    elif seconds < 3600:
        return f"{seconds // 60}m ago"
    else:
        return f"{seconds // 3600}h ago"


# ── CLI COMMANDS ──────────────────────────────────────────────────────────────
@click.group()
@click.option("--server", default=SERVER_URL, help="Team server URL")
@click.option("--key", required=True, help="Operator API key")
@click.pass_context
def cli(ctx, server, key):
    """
    C2 Framework Operator Console — lab use only.
    
    Commands:\n
      sessions   List active implant sessions\n
      interact   Interact with a specific session\n
      tasks      View task history for a session\n
    """
    global SERVER_URL, API_KEY
    SERVER_URL = server
    API_KEY = key
    ctx.ensure_object(dict)


@cli.command()
def sessions():
    """List all active implant sessions."""
    data = server_request("get", "/sessions")
    if data is None:
        return
    
    if not data:
        rich_console.print("[yellow][!] No active sessions[/yellow]")
        return
    
    table = Table(
        title="Active Sessions",
        box=box.ROUNDED,
        border_style="cyan",
        show_header=True,
        header_style="bold cyan"
    )
    
    table.add_column("ID (short)", style="bright_white", width=12)
    table.add_column("Hostname",   style="green")
    table.add_column("Username",   style="yellow")
    table.add_column("OS",         style="blue")
    table.add_column("IP",         style="white")
    table.add_column("Last Seen",  style="magenta")
    
    for s in data:
        short_id = s["session_id"][:8] + "..."
        table.add_row(
            short_id,
            s["hostname"] or "unknown",
            s["username"] or "unknown",
            s["os_info"]  or "unknown",
            s["ip_address"] or "unknown",
            format_time_ago(s.get("last_seen")),
        )
    
    rich_console.print(table)
    rich_console.print(f"\n[dim]Total: {len(data)} session(s)[/dim]")


@cli.command()
@click.argument("session_id_prefix")
def interact(session_id_prefix: str):
    """
    Drop into an interactive shell with a specific session.
    
    SESSION_ID_PREFIX: First 8 characters of the session ID
    (displayed in the sessions command output)
    
    Commands during interaction:\n
      Any text  → Queued as a shell command on the implant\n
      tasks     → View pending/completed tasks\n
      exit/quit → Return to the main console\n
    
    Note on latency: Commands are not executed immediately.
    They are queued and executed on the implant's next check-in.
    With a 30-second sleep interval, expect up to 30+ seconds between
    issuing a command and seeing the result.
    """
    # Resolve the full session ID from the prefix
    all_sessions = server_request("get", "/sessions") or []
    
    matched = [
        s for s in all_sessions
        if s["session_id"].startswith(session_id_prefix)
    ]
    
    if not matched:
        rich_console.print(f"[red][-] No session matching '{session_id_prefix}'[/red]")
        return
    
    if len(matched) > 1:
        rich_console.print(f"[yellow][!] Multiple sessions match. Be more specific.[/yellow]")
        return
    
    session = matched[0]
    session_id = session["session_id"]
    
    rich_console.print(Panel(
        f"[bold green]Session: {session_id}[/bold green]\n"
        f"Host: {session['hostname']} | User: {session['username']}\n"
        f"OS: {session['os_info']} | IP: {session['ip_address']}\n"
        f"[dim]Type 'tasks' to see history. Type 'exit' to leave.[/dim]",
        title="[bold]Interactive Session[/bold]",
        border_style="green"
    ))
    
    while True:
        try:
            # Rich prompt
            command = rich_console.input(
                f"[bold red]c2[/bold red] "
                f"[bold white]{session['username']}@{session['hostname']}[/bold white] "
                f"[bold cyan]>[/bold cyan] "
            ).strip()
        except (KeyboardInterrupt, EOFError):
            rich_console.print("\n[yellow][!] Use 'exit' to leave the session[/yellow]")
            continue
        
        if not command:
            continue
        
        if command.lower() in ("exit", "quit", "back"):
            break
        
        if command.lower() == "tasks":
            view_tasks_for_session(session_id)
            continue
        
        if command.lower() == "results":
            view_latest_results(session_id)
            continue
        
        # Queue the command on the server
        result = server_request(
            "post",
            f"/task/{session_id}",
            json={"command": command}
        )
        
        if result:
            task_id = result.get("task_id", "?")[:8]
            rich_console.print(
                f"[dim][+] Task {task_id}... queued. "
                f"Waiting for next check-in...[/dim]"
            )
            
            # Poll for results — wait up to 90 seconds
            rich_console.print("[dim]Polling for results (Ctrl+C to stop)...[/dim]")
            poll_for_result(session_id, result["task_id"])


def poll_for_result(session_id: str, task_id: str, timeout: int = 90):
    """
    Poll the server for a task result.
    Displays the result when it arrives or times out after 90 seconds.
    """
    deadline = time.time() + timeout
    
    while time.time() < deadline:
        tasks = server_request("get", f"/tasks/{session_id}") or []
        
        for task in tasks:
            if task["task_id"] == task_id and task["status"] == "DONE":
                rich_console.print(
                    Panel(
                        task.get("result", "(no output)"),
                        title=f"[bold green]Result — {task['command'][:50]}[/bold green]",
                        border_style="green",
                    )
                )
                return
        
        time.sleep(3)
    
    rich_console.print("[yellow][!] Timed out waiting for result. Use 'tasks' to check later.[/yellow]")


def view_tasks_for_session(session_id: str):
    """Display a table of all tasks for the current session."""
    tasks = server_request("get", f"/tasks/{session_id}") or []
    
    if not tasks:
        rich_console.print("[yellow][!] No tasks found[/yellow]")
        return
    
    table = Table(
        title="Task History",
        box=box.SIMPLE,
        border_style="dim"
    )
    table.add_column("Task ID",   width=10, style="dim")
    table.add_column("Command",   width=30, style="white")
    table.add_column("Status",    width=10)
    table.add_column("Created",   width=14, style="dim")
    
    status_colors = {
        "PENDING": "yellow",
        "SENT":    "blue",
        "DONE":    "green",
        "ERROR":   "red",
    }
    
    for task in tasks:
        status = task["status"]
        color = status_colors.get(status, "white")
        table.add_row(
            task["task_id"][:8] + "...",
            task["command"][:30] + ("..." if len(task["command"]) > 30 else ""),
            f"[{color}]{status}[/{color}]",
            format_time_ago(task.get("created_at")),
        )
    
    rich_console.print(table)


def view_latest_results(session_id: str):
    """Show the output of the most recently completed task."""
    tasks = server_request("get", f"/tasks/{session_id}") or []
    
    done_tasks = [t for t in tasks if t["status"] == "DONE"]
    if not done_tasks:
        rich_console.print("[yellow][!] No completed tasks[/yellow]")
        return
    
    latest = done_tasks[0]
    rich_console.print(Panel(
        latest.get("result", "(no output)"),
        title=f"[bold]Latest Result — {latest['command'][:50]}[/bold]",
        border_style="cyan",
    ))


if __name__ == "__main__":
    cli()
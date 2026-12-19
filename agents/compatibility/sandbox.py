"""A clean, disposable Ubuntu 24.04 machine in Docker.

Every compatibility check runs its scripts here, so a defense can
change permissions, kill processes or block ports without touching
the real computer. The container is removed at the end, also when
something fails in the middle. No LLM.
"""
import subprocess
from pathlib import Path

from agents.compatibility.models import StepResult

# The image is built once from the Dockerfile next to this file
IMAGE = "blockpile-sandbox:24.04"
DOCKERFILE_DIR = Path(__file__).resolve().parent

# Where the scripts are copied inside the container
SCRIPTS_DIR = "/blockpile"

# Every command stops after this many seconds
COMMAND_TIMEOUT = 60


class SandboxError(Exception):
    """Docker itself failed, so nothing can be tested."""


def _docker(*args: str, timeout: int = 120) -> str:
    try:
        done = subprocess.run(
            ["docker", *args], capture_output=True, text=True,
            timeout=timeout,
        )
    except FileNotFoundError as error:
        raise SandboxError("Docker is not installed") from error
    except subprocess.TimeoutExpired as error:
        raise SandboxError(f"docker {args[0]} did not finish") from error
    if done.returncode != 0:
        raise SandboxError(
            f"docker {args[0]} failed: {done.stderr.strip()}"
        )
    return done.stdout


def ensure_image() -> None:
    """Build the image the first time. Later runs reuse it."""
    try:
        _docker("image", "inspect", IMAGE)
    except SandboxError:
        print(f"Building the sandbox image {IMAGE} (once)...")
        _docker("build", "-t", IMAGE, str(DOCKERFILE_DIR), timeout=900)


class Sandbox:
    """Use as: with Sandbox() as sb: sb.run(...)"""

    def __init__(self, network: bool = False):
        # No network by default: a real attack must not reach out
        self.network = network
        self.id = ""

    def __enter__(self) -> "Sandbox":
        ensure_image()
        flags = [
            "run", "-d", "--rm",
            # A real init process, so killed processes are reaped
            "--init",
            # Lets network defenses (iptables) work inside the container
            "--cap-add", "NET_ADMIN",
            "--memory", "512m", "--pids-limit", "512",
        ]
        if not self.network:
            flags += ["--network", "none"]
        self.id = _docker(*flags, IMAGE).strip()
        _docker("exec", self.id, "mkdir", "-p", SCRIPTS_DIR)
        return self

    def copy_scripts(self, scripts: dict[str, str]) -> None:
        """Write each script as /blockpile/<name>.sh."""
        for name, code in scripts.items():
            subprocess.run(
                ["docker", "exec", "-i", self.id, "sh", "-c",
                 f"cat > {SCRIPTS_DIR}/{name}.sh && "
                 f"chmod 755 {SCRIPTS_DIR}/{name}.sh"],
                input=code, text=True, check=True, timeout=30,
            )

    def run(
        self,
        name: str,
        command: str,
        user: str = "root",
        env: dict[str, str] | None = None,
        shell: str = "bash",
        timeout: int = COMMAND_TIMEOUT,
    ) -> StepResult:
        """Run one command as one user, and keep everything it printed."""
        args = ["exec", "-u", user]
        for key, value in (env or {}).items():
            # Passed as separate arguments, so values are never
            # interpreted by the host shell
            args += ["-e", f"{key}={value}"]
        # A login-like start: HOME and the working directory are the
        # user's own, like a Caldera agent that this user started
        home = self._home(user)
        args += ["-e", f"HOME={home}", "-w", home]
        # timeout runs inside the container, so a stuck attack is
        # really stopped. 124 means it ran out of time
        args += [self.id, "timeout", "-k", "5", str(timeout),
                 shell, "-c", command]
        done = subprocess.run(
            ["docker", *args], capture_output=True, text=True,
            timeout=timeout + 30,
        )
        return StepResult(
            name=name, command=command, user=user,
            exit_code=done.returncode,
            stdout=done.stdout[-4000:], stderr=done.stderr[-4000:],
        )

    def _home(self, user: str) -> str:
        done = subprocess.run(
            ["docker", "exec", self.id, "getent", "passwd", user],
            capture_output=True, text=True, timeout=30,
        )
        fields = done.stdout.strip().split(":")
        return fields[5] if len(fields) > 5 and fields[5] else "/"

    def __exit__(self, *_) -> None:
        if self.id:
            subprocess.run(["docker", "rm", "-f", self.id],
                           capture_output=True, timeout=60)


# Runs only when you execute this module directly: a quick self-test
if __name__ == "__main__":
    with Sandbox() as sb:
        print(sb.run("hello", "id; cat /etc/os-release | head -1"))
        print(sb.run("timeout", "sleep 5", timeout=2))

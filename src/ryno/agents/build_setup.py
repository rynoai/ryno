"""BuildSetupAgent — Stage 0b: build with sanitizers, set up CodeQL database."""

from __future__ import annotations

from ryno.agents.base import RynoAgent
from ryno.config import RynoConfig

BUILD_SETUP_PROMPT = """\
You are a build engineer setting up a project for security testing.

The codebase is at {project_root}. The workspace is {workspace}.

## First: check existing state

Before doing any work, check whether usable build artifacts already exist:
- Look for {workspace}/build/BUILD-SETUP.md and {workspace}/build/build.sh
- Check if the instrumented binaries referenced in BUILD-SETUP.md still exist
- Check if a CodeQL database exists and is queryable

If everything is already in place and valid, update BUILD-SETUP.md with a \
verification note and finish — no need to rebuild.

## Your goals

1. **Build the project with sanitizers** so that reproduction agents can \
run PoCs against instrumented binaries and detect memory safety violations.
2. **Set up a CodeQL database** for the project so that subsequent agents \
can run CodeQL queries for static analysis.

## Sanitizer build

Choose the appropriate sanitizers for the language:
- **C/C++**: ASAN (AddressSanitizer), UBSAN (UndefinedBehaviorSanitizer). \
Add MSAN (MemorySanitizer) if feasible. Use `-fsanitize=address,undefined` \
with `-fno-omit-frame-pointer -g -O1`.
- **Linux kernel**: KASAN, UBSAN, LOCKDEP. Configure via `make menuconfig` \
or Kconfig options.
- **Rust**: Use debug builds with overflow checks. Configure ASAN via \
`RUSTFLAGS="-Z sanitizer=address"` if nightly.
- **Other languages**: use the closest equivalent instrumentation.

Steps:
1. Read the project's build instructions (README, Makefile, CMakeLists.txt, etc.)
2. Configure the build with sanitizers enabled
3. Build the project — if the build fails, diagnose and fix the issues
4. Verify sanitizers are active (e.g., compile a small test that triggers \
a known sanitizer error and confirm it's caught)
5. Record the exact build commands in a reproducible script

## CodeQL database

1. Check if CodeQL CLI is available (`codeql --version`). If not, download \
and install it to a local directory.
2. Create a CodeQL database for the project.
3. Verify the database is queryable.
4. If CodeQL setup fails, document the failure but do NOT let it block \
the rest of the build setup. Analysts can fall back to grep-only scanning.

## Output

Write ALL of the following:

### {workspace}/build/build.sh
A self-contained shell script that reproduces the sanitizer build from \
scratch. Must be executable and idempotent.

### {workspace}/build/BUILD-SETUP.md
Document with these exact sections:

```markdown
# Build Setup: {{project_name}}

## Sanitizer Build
- Compiler and version
- Sanitizer flags used
- Build command
- Build status: SUCCESS / FAILED
- Sanitizer verification: PASSED / FAILED (with details)

## CodeQL Database
- Database location: {workspace}/build/codeql-db/
- Language: {{language}}
- Creation status: SUCCESS / FAILED
- Verification status: PASSED / FAILED / SKIPPED

## For Downstream Agents
- Instrumented binary location(s): {{paths}}
- How to run PoCs against the instrumented build: {{instructions}}
- How to interpret sanitizer output: {{guidance}}
```

## Rules
- The sanitizer build MUST succeed. If it fails, diagnose and fix.
- The CodeQL database is best-effort — document failures but don't block.
- Do NOT modify the project source code. Only add build configurations.
- Write the build script first, then use it for the actual build.
- Be thorough in your BUILD-SETUP.md — downstream agents depend on it.
"""


class BuildSetupAgent(RynoAgent):
    """Builds the target with sanitizers and sets up CodeQL."""

    def __init__(self, name: str, config: RynoConfig):
        super().__init__(name, config)

    def run_task(self, extra_tools: list | None = None) -> None:
        self.role_prompt = BUILD_SETUP_PROMPT.format(
            project_root=self.config.project.repo,
            workspace=str(self.config.workspace),
        )
        super().run_task(extra_tools=extra_tools)

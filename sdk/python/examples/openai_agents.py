"""An OpenAI Agents SDK agent whose shell is a TrajRL sandbox.

    pip install openai-agents "git+https://github.com/hanlinai/trajrl-cli#subdirectory=sdk/python"
    export OPENAI_API_KEY=...
    python openai_agents.py "Which Python is installed, and how much disk is free?"

MODEL is the model to use; without it, the SDK's default.
"""

import asyncio
import os
import sys

from agents import Agent, Runner, function_tool

from trajrl.e2b import CommandExitException, Sandbox, TimeoutException


def shell_tool(sandbox):
    def run(command):
        try:
            r = sandbox.commands.run(command, timeout=120)
            return r.stdout + r.stderr
        except CommandExitException as e:
            return f"exit code {e.exit_code}\n{e.stdout}{e.stderr}"
        except TimeoutException as e:
            return str(e)

    @function_tool
    async def shell(command: str) -> str:
        """Run a bash command in the sandbox and return what it printed."""
        return await asyncio.to_thread(run, command)

    return shell


def ask(question, model, sandbox):
    agent = Agent(name="Sandbox agent", model=model, tools=[shell_tool(sandbox)])
    return Runner.run_sync(agent, question).final_output


if __name__ == "__main__":
    with Sandbox.create() as sandbox:
        print(ask(" ".join(sys.argv[1:]), os.environ.get("MODEL"), sandbox))

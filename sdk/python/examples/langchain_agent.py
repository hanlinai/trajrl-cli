"""A LangChain agent whose shell is a TrajRL sandbox.

    pip install langchain langchain-anthropic "git+https://github.com/hanlinai/trajrl-cli#subdirectory=sdk/python"
    export ANTHROPIC_API_KEY=...
    python langchain_agent.py "Which Python is installed, and how much disk is free?"

MODEL is any model LangChain knows, as provider:model.
"""

import os
import sys

from langchain.agents import create_agent

from trajrl.e2b import CommandExitException, Sandbox, TimeoutException


def shell_tool(sandbox):
    def shell(command: str) -> str:
        """Run a bash command in the sandbox and return what it printed."""
        try:
            r = sandbox.commands.run(command, timeout=120)
            return r.stdout + r.stderr
        except CommandExitException as e:
            return f"exit code {e.exit_code}\n{e.stdout}{e.stderr}"
        except TimeoutException as e:
            return str(e)

    return shell


def ask(question, model, sandbox):
    agent = create_agent(model, tools=[shell_tool(sandbox)])
    answer = agent.invoke({"messages": [{"role": "user", "content": question}]})
    return answer["messages"][-1].text


if __name__ == "__main__":
    with Sandbox.create() as sandbox:
        print(ask(" ".join(sys.argv[1:]), os.environ.get("MODEL", "anthropic:claude-opus-5-6"), sandbox))

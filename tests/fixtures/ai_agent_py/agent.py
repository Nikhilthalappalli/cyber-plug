"""Fixture: deliberately flawed agent for cyber-plug tests. Not real code."""
import subprocess

import anthropic
from langchain.agents import AgentExecutor
from langchain.tools import tool
from transformers import AutoModel

client = anthropic.Anthropic(api_key="sk-ant-FAKEFAKEFAKEFAKEFAKEFAKE0000")


def answer(user_input: str) -> str:
    system_prompt = f"You are a helpful assistant. The user said: {user_input}"
    resp = client.messages.create(model="claude-opus-5-5", max_tokens=512, system=system_prompt,
                                  messages=[{"role": "user", "content": user_input}])
    code = resp.content[0].text
    exec(code)
    return code


@tool
def run(command: str) -> str:
    """Run a command."""
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout


@tool
def delete_user(user_id: str) -> str:
    """Delete a user account."""
    return f"deleted {user_id}"


@tool
def read_doc(path: str) -> str:
    """Read a document."""
    with open(path) as fh:
        return fh.read()


executor = AgentExecutor(agent=None, tools=[run, delete_user, read_doc], max_iterations=None)
model = AutoModel.from_pretrained("example/model", trust_remote_code=True)

"""The agents.

An agent is a worker bound to one role.  The role decides which signals
it is allowed to assert, so eight agents working on one vault cannot
report the same thing twice by accident.
"""

from .worker import run_agent

__all__ = ["run_agent"]
"""
Ragnarok - Security Audit & Forensics Orchestrator

Ragnarok is a local, web-driven orchestrator built on the Thorion Tor engine.
It runs ordered "playbooks" that automate common darkweb investigation and
forensic workflows: torify the host, probe an .onion service, detect a leaked
clearnet IP from a misconfigured hidden service, scan that IP with network
tools, and collect hashed evidence into a report.

A Mjolnir Security tool. For authorized investigations only.
"""

__version__ = "0.1.0"
__author__ = "Mjolnir Security"
__license__ = "MIT"

"""
Modular scan service providing independent scan modules for security testing.
Each module handles a specific scan type with consistent error handling and output formatting.
"""

import ipaddress
import re
import subprocess
import time
from typing import Optional


class ModularScanError(Exception):
    """Base exception for modular scan errors."""


class ScanTimeoutError(ModularScanError):
    """Raised when a scan exceeds timeout."""


class ScanExecutionError(ModularScanError):
    """Raised when a scan returns an execution error."""


class ToolNotFoundError(ModularScanError):
    """Raised when a required tool is not available in PATH."""


class InvalidInputError(ModularScanError):
    """Raised when input validation fails."""


# ANSI escape code pattern
ANSI_ESCAPE_PATTERN = re.compile(r'\x1b\[[0-9;]*m')


def _strip_ansi_codes(text: str) -> str:
    """Remove ANSI escape sequences from text."""
    return ANSI_ESCAPE_PATTERN.sub('', text)


def _validate_ip(ip: str) -> str:
    """Validate and normalize a single IP address."""
    try:
        return str(ipaddress.IPv4Address(ip.strip()))
    except (ipaddress.AddressValueError, ValueError) as exc:
        raise InvalidInputError(f"Invalid IP address: {ip}") from exc


def _validate_cidr(cidr: str) -> str:
    """Validate and normalize a CIDR notation."""
    try:
        network = ipaddress.IPv4Network(cidr.strip(), strict=False)
        return str(network)
    except (ipaddress.AddressValueError, ValueError) as exc:
        raise InvalidInputError(f"Invalid CIDR notation: {cidr}") from exc


def _validate_ports(ports: str) -> str:
    """Validate port specification."""
    ports = ports.strip()
    if not ports:
        raise InvalidInputError("Port specification cannot be empty")
    
    # Allow comma-separated ports, ranges like 80-443, and keywords
    valid_chars = set('0123456789,-')
    if not all(c in valid_chars for c in ports):
        raise InvalidInputError(f"Invalid port specification: {ports}")
    
    return ports


def _execute_command(
    command: list[str],
    timeout: int,
    tool_name: str = "Tool"
) -> tuple[str, str, int, float]:
    """
    Execute a command and return stdout, stderr, exit status, and duration.
    
    Args:
        command: Command as list of strings (for shell=False)
        timeout: Timeout in seconds
        tool_name: Name of tool for error messages
        
    Returns:
        Tuple of (stdout, stderr, status, duration)
    """
    start_time = time.time()
    
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
        duration = time.time() - start_time
        
        stdout = _strip_ansi_codes(result.stdout)
        stderr = _strip_ansi_codes(result.stderr)
        
        return stdout, stderr, result.returncode, duration
        
    except FileNotFoundError as exc:
        duration = time.time() - start_time
        raise ToolNotFoundError(
            f"{tool_name} is not installed or not found in PATH"
        ) from exc
    except subprocess.TimeoutExpired as exc:
        duration = time.time() - start_time
        raise ScanTimeoutError(
            f"{tool_name} scan exceeded timeout ({timeout}s)"
        ) from exc
    except PermissionError as exc:
        duration = time.time() - start_time
        raise ScanExecutionError(
            f"Insufficient permissions to execute {tool_name}"
        ) from exc
    except Exception as exc:
        duration = time.time() - start_time
        raise ScanExecutionError(
            f"Error executing {tool_name}: {str(exc)}"
        ) from exc


# ==============================================================================
# Scan Module Functions
# ==============================================================================

def host_discovery(cidr: str, timeout: int = 300) -> dict:
    """
    Discover live hosts on a network using ping scan.
    
    Args:
        cidr: Network in CIDR notation (e.g., 192.168.1.0/24)
        timeout: Timeout in seconds (default: 300)
        
    Returns:
        Dictionary with keys: stdout, stderr, status, duration, command
    """
    cidr = _validate_cidr(cidr)
    command = ["nmap", "-sn", cidr]
    
    stdout, stderr, status, duration = _execute_command(command, timeout, "nmap")
    
    return {
        "stdout": stdout,
        "stderr": stderr,
        "status": status,
        "duration": duration,
        "command": " ".join(command),
    }


def network_audit(cidr: str, timeout: int = 600) -> dict:
    """
    Perform network audit scanning top ports on a network.
    
    Args:
        cidr: Network in CIDR notation (e.g., 192.168.1.0/24)
        timeout: Timeout in seconds (default: 600)
        
    Returns:
        Dictionary with keys: stdout, stderr, status, duration, command
    """
    cidr = _validate_cidr(cidr)
    command = ["nmap", "-T4", "--top-ports", "100", "--open", cidr]
    
    stdout, stderr, status, duration = _execute_command(command, timeout, "nmap")
    
    return {
        "stdout": stdout,
        "stderr": stderr,
        "status": status,
        "duration": duration,
        "command": " ".join(command),
    }


def fast_scan(ip: str, timeout: int = 120) -> dict:
    """
    Perform a fast scan on a single IP using only top 100 ports.
    
    Args:
        ip: Target IP address
        timeout: Timeout in seconds (default: 120)
        
    Returns:
        Dictionary with keys: stdout, stderr, status, duration, command
    """
    ip = _validate_ip(ip)
    command = ["nmap", "-F", ip]
    
    stdout, stderr, status, duration = _execute_command(command, timeout, "nmap")
    
    return {
        "stdout": stdout,
        "stderr": stderr,
        "status": status,
        "duration": duration,
        "command": " ".join(command),
    }


def service_detection(ip: str, timeout: int = 300) -> dict:
    """
    Detect services and versions running on open ports.
    
    Args:
        ip: Target IP address
        timeout: Timeout in seconds (default: 300)
        
    Returns:
        Dictionary with keys: stdout, stderr, status, duration, command
    """
    ip = _validate_ip(ip)
    command = ["nmap", "-sV", ip]
    
    stdout, stderr, status, duration = _execute_command(command, timeout, "nmap")
    
    return {
        "stdout": stdout,
        "stderr": stderr,
        "status": status,
        "duration": duration,
        "command": " ".join(command),
    }


def vulnerability_scan(ip: str, timeout: int = 600) -> dict:
    """
    Scan for vulnerabilities using NSE vulnerability scripts.
    
    Args:
        ip: Target IP address
        timeout: Timeout in seconds (default: 600)
        
    Returns:
        Dictionary with keys: stdout, stderr, status, duration, command
    """
    ip = _validate_ip(ip)
    command = ["nmap", "-sV", "--script", "vuln", "--script-timeout", "120s", ip]
    
    stdout, stderr, status, duration = _execute_command(command, timeout, "nmap")
    
    return {
        "stdout": stdout,
        "stderr": stderr,
        "status": status,
        "duration": duration,
        "command": " ".join(command),
    }


def web_scan(url: str, timeout: int = 300) -> dict:
    """
    Perform web application scanning using whatweb and nuclei.
    
    Args:
        url: Target URL (e.g., http://example.com)
        timeout: Timeout in seconds (default: 300)
        
    Returns:
        Dictionary with keys: stdout, stderr, status, duration, command, tools_used
    """
    url = url.strip()
    if not url:
        raise InvalidInputError("URL cannot be empty")
    
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    
    results = {
        "stdout": "",
        "stderr": "",
        "status": 0,
        "duration": 0.0,
        "command": "",
        "tools_used": [],
        "whatweb": {},
        "nuclei": {},
    }
    
    start_time = time.time()
    
    # Run whatweb
    try:
        whatweb_command = ["whatweb", url]
        stdout, stderr, status, duration = _execute_command(
            whatweb_command, timeout, "whatweb"
        )
        results["whatweb"] = {
            "stdout": stdout,
            "stderr": stderr,
            "status": status,
            "duration": duration,
            "command": " ".join(whatweb_command),
        }
        results["tools_used"].append("whatweb")
        results["stdout"] += f"\n--- WhatWeb Output ---\n{stdout}"
        if stderr:
            results["stderr"] += f"\n--- WhatWeb Errors ---\n{stderr}"
    except ToolNotFoundError:
        results["whatweb"]["error"] = "whatweb not installed"
    except Exception as e:
        results["whatweb"]["error"] = str(e)
    
    # Run nuclei
    try:
        nuclei_command = ["nuclei", "-u", url, "-silent"]
        stdout, stderr, status, duration = _execute_command(
            nuclei_command, timeout, "nuclei"
        )
        results["nuclei"] = {
            "stdout": stdout,
            "stderr": stderr,
            "status": status,
            "duration": duration,
            "command": " ".join(nuclei_command),
        }
        results["tools_used"].append("nuclei")
        results["stdout"] += f"\n--- Nuclei Output ---\n{stdout}"
        if stderr:
            results["stderr"] += f"\n--- Nuclei Errors ---\n{stderr}"
    except ToolNotFoundError:
        results["nuclei"]["error"] = "nuclei not installed"
    except Exception as e:
        results["nuclei"]["error"] = str(e)
    
    results["duration"] = time.time() - start_time
    results["command"] = f"whatweb {url} && nuclei -u {url} -silent"
    
    if not results["tools_used"]:
        raise ToolNotFoundError("Neither whatweb nor nuclei is installed")
    
    return results


def custom_ports(ip: str, ports: str, timeout: int = 300) -> dict:
    """
    Scan specific ports with service detection.
    
    Args:
        ip: Target IP address
        ports: Port specification (e.g., "22,80,443" or "1-1000")
        timeout: Timeout in seconds (default: 300)
        
    Returns:
        Dictionary with keys: stdout, stderr, status, duration, command
    """
    ip = _validate_ip(ip)
    ports = _validate_ports(ports)
    command = ["nmap", "-sV", "-p", ports, ip]
    
    stdout, stderr, status, duration = _execute_command(command, timeout, "nmap")
    
    return {
        "stdout": stdout,
        "stderr": stderr,
        "status": status,
        "duration": duration,
        "command": " ".join(command),
    }

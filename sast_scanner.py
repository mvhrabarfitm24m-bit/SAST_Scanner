#!/usr/bin/env python3
"""
SAST & Secrets Scanner
Performs static application security testing (SAST) and secrets scanning.
Uses regex-based scanning for multiple languages (no Semgrep dependency).
"""

import re
import json
import logging
from pathlib import Path
from typing import List, Dict
from datetime import datetime
import hashlib

logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')

class SASTScanner:
    def __init__(self, project_path: str = "."):
        self.project_path = Path(project_path).resolve()
        self.results = {
            "scan_timestamp": datetime.now().isoformat(),
            "project_path": str(self.project_path),
            "findings": [],
            "summary": {},
            "scan_methods": []
        }

    def scan_project(self):
        """Run all enabled scans and return results."""
        print(f"🔍 Starting SAST & Secrets scan for: {self.project_path}")
        regex_findings = self._run_custom_regex_scans()
        self.results["findings"] = regex_findings
        self.results["scan_methods"] = ["regex"]
        self._generate_summary()
        return self.results

    def _scan_with_patterns(self, file_glob, patterns, lang=None):
        """Generic regex scan for given file glob and patterns."""
        findings = []
        if self.project_path.is_dir():
            files = self.project_path.rglob(file_glob)
        else:
            files = [self.project_path] if str(self.project_path).endswith(file_glob[1:]) else []
        for file_path in files:
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                    for pattern_tuple in patterns:
                        if len(pattern_tuple) == 4:
                            pattern, description, severity, ftype = pattern_tuple
                        else:
                            pattern, description, severity = pattern_tuple
                            ftype = "code_vulnerability"
                        for match in re.finditer(pattern, content, re.IGNORECASE):
                            line = content[:match.start()].count('\n') + 1
                            message = f"{description}: {match.group()[:50]}..."
                            finding_id = hashlib.md5(f"{file_path}:{line}:{message}".encode()).hexdigest()
                            findings.append({
                                "id": finding_id,
                                "type": ftype,
                                "severity": severity,
                                "file": str(file_path.relative_to(self.project_path) if self.project_path.is_dir() else file_path),
                                "line": line,
                                "message": message,
                                "source": f"regex-{lang}" if lang else "regex"
                            })
            except Exception as e:
                logging.warning(f"Error scanning {file_path}: {e}")
        return findings

    def _run_custom_regex_scans(self):
        """Run all language-specific regex scans."""
        findings = []
        language_extensions = {
            'python': ['.py'],
            'php': ['.php'],
            'javascript': ['.js', '.jsx'],
            'go': ['.go'],
            'java': ['.java'],
            'csharp': ['.cs'],
            'ruby': ['.rb'],
            'html': ['.html', '.htm'],
            'xml': ['.xml'],
        }
        language_patterns = {
            'python': [
                # Code execution vulnerabilities
                (r'eval\s*\(', "Use of eval() function", "high", "code_vulnerability"),
                (r'exec\s*\(', "Use of exec() function", "high", "code_vulnerability"),
                (r'os\.system\s*\(', "Use of os.system()", "medium", "code_vulnerability"),
                (r'subprocess\.call\s*\(', "Use of subprocess.call()", "medium", "code_vulnerability"),
                (r'subprocess\.run\s*\(.*shell\s*=\s*True', "Use of subprocess.run() with shell=True", "high", "code_vulnerability"),
                (r'os\.popen\s*\(', "Use of os.popen()", "medium", "code_vulnerability"),
                
                # SQL Injection patterns
                (r'execute\s*\(.*[+].*\)', "Possible SQL injection via string concatenation in SQL query", "high", "sql_injection"),
                (r'cursor\.execute\s*\(.*[+].*\)', "Possible SQL injection via string concatenation", "high", "sql_injection"),
                (r'query\s*=\s*["\'].*[+].*["\']', "SQL query with string concatenation (possible SQL injection)", "high", "sql_injection"),
                (r'SELECT.*[+].*FROM', "SQL query with string concatenation", "high", "sql_injection"),
                (r'INSERT.*[+].*INTO', "SQL INSERT with string concatenation", "high", "sql_injection"),
                (r'UPDATE.*[+].*SET', "SQL UPDATE with string concatenation", "high", "sql_injection"),
                (r'DELETE.*[+].*FROM', "SQL DELETE with string concatenation", "high", "sql_injection"),
                
                # Deserialization vulnerabilities
                (r'pickle\.loads\s*\(', "Use of pickle.loads() (unsafe deserialization)", "high", "deserialization"),
                (r'pickle\.load\s*\(', "Use of pickle.load() (unsafe deserialization)", "high", "deserialization"),
                (r'marshal\.loads\s*\(', "Use of marshal.loads() (unsafe deserialization)", "high", "deserialization"),
                (r'yaml\.load\s*\(', "Use of yaml.load() without Loader (unsafe deserialization)", "high", "deserialization"),
                
                # Path traversal vulnerabilities
                (r'open\s*\(.*[+].*\)', "File path manipulation (possible path traversal)", "medium", "path_traversal"),
                (r'os\.path\.join\s*\(.*[+].*\)', "Path construction with string concatenation", "medium", "path_traversal"),
                (r'\.\./', "Path traversal pattern (../)", "medium", "path_traversal"),
                
                # Input validation issues
                (r'input\s*\(', "Use of input() without validation", "medium", "input_validation"),
                (r'raw_input\s*\(', "Use of raw_input() without validation", "medium", "input_validation"),
                
                # HTTP/Web vulnerabilities
                (r'requests\.get\s*\(.*[+].*\)', "HTTP request with string concatenation (possible SSRF)", "medium", "ssrf"),
                (r'urllib\.request\.urlopen\s*\(.*[+].*\)', "URL construction with string concatenation", "medium", "ssrf"),
                (r'http\.client\.HTTPConnection\s*\(.*[+].*\)', "HTTP connection with string concatenation", "medium", "ssrf"),
                
                # XML vulnerabilities
                (r'xml\.etree\.ElementTree\.parse\s*\(', "XML parsing without security measures", "medium", "xxe"),
                (r'lxml\.etree\.parse\s*\(', "XML parsing without security measures", "medium", "xxe"),
                
                # General security issues
                (r'\bassert\b', "Use of assert (can be security risk in production)", "low", "code_vulnerability"),
                (r'__import__\s*\(', "Use of __import__() function", "high", "code_vulnerability"),
                (r'compile\s*\(', "Use of compile() function", "medium", "code_vulnerability"),
                (r'globals\s*\(', "Use of globals() function", "medium", "code_vulnerability"),
                (r'locals\s*\(', "Use of locals() function", "medium", "code_vulnerability"),
                
                # Hardcoded secrets
                (r'password\s*=\s*["\"][^"\"]+["\"]', "Hardcoded password", "high", "hardcoded_secret"),
                (r'secret\s*=\s*["\"][^"\"]+["\"]', "Hardcoded secret", "high", "hardcoded_secret"),
                (r'api_key\s*=\s*["\"][^"\"]+["\"]', "Hardcoded API key", "high", "hardcoded_secret"),
                (r'token\s*=\s*["\"][^"\"]+["\"]', "Hardcoded token", "high", "hardcoded_secret"),
                (r'private_key\s*=\s*["\"][^"\"]+["\"]', "Hardcoded private key", "high", "hardcoded_secret"),
                (r'access_token\s*=\s*["\"][^"\"]+["\"]', "Hardcoded access token", "high", "hardcoded_secret"),
            ],
            'php': [
                # Code execution vulnerabilities
                (r'eval\s*\(', "Use of eval() function", "high", "code_vulnerability"),
                (r'base64_decode\s*\(', "Use of base64_decode() (may hide malicious code)", "medium", "code_vulnerability"),
                (r'\bexec\s*\(', "Command execution (exec)", "high", "code_vulnerability"),
                (r'\bsystem\s*\(', "Command execution (system)", "high", "code_vulnerability"),
                (r'\bshell_exec\s*\(', "Command execution (shell_exec)", "high", "code_vulnerability"),
                (r'\bpopen\s*\(', "Command execution (popen)", "high", "code_vulnerability"),
                (r'\bproc_open\s*\(', "Command execution (proc_open)", "high", "code_vulnerability"),
                (r'\bpassthru\s*\(', "Command execution (passthru)", "high", "code_vulnerability"),
                (r'\bpcntl_exec\s*\(', "Command execution (pcntl_exec)", "high", "code_vulnerability"),
                (r'\bcreate_function\s*\(', "Use of create_function() (deprecated and dangerous)", "high", "code_vulnerability"),
                
                # SQL Injection patterns
                (r'mysql_query\s*\(', "Use of mysql_query() (possible SQL injection)", "high", "sql_injection"),
                (r'mysqli_query\s*\(.*[+].*\)', "SQL query with string concatenation", "high", "sql_injection"),
                (r'SELECT.*[+].*FROM', "SQL query with string concatenation", "high", "sql_injection"),
                (r'INSERT.*[+].*INTO', "SQL INSERT with string concatenation", "high", "sql_injection"),
                (r'UPDATE.*[+].*SET', "SQL UPDATE with string concatenation", "high", "sql_injection"),
                (r'DELETE.*[+].*FROM', "SQL DELETE with string concatenation", "high", "sql_injection"),
                (r'\$_(GET|POST|REQUEST|COOKIE)\s*\[.*\].*SELECT', "User input in SQL SELECT", "high", "sql_injection"),
                (r'\$_(GET|POST|REQUEST|COOKIE)\s*\[.*\].*INSERT', "User input in SQL INSERT", "high", "sql_injection"),
                (r'\$_(GET|POST|REQUEST|COOKIE)\s*\[.*\].*UPDATE', "User input in SQL UPDATE", "high", "sql_injection"),
                (r'\$_(GET|POST|REQUEST|COOKIE)\s*\[.*\].*DELETE', "User input in SQL DELETE", "high", "sql_injection"),
                
                # XSS vulnerabilities
                (r'echo\s*\$_(GET|POST|REQUEST|COOKIE)', "Direct output of user input (possible XSS)", "high", "xss"),
                (r'print\s*\$_(GET|POST|REQUEST|COOKIE)', "Direct output of user input (possible XSS)", "high", "xss"),
                (r'printf\s*\(.*\$_(GET|POST|REQUEST|COOKIE)', "Direct output of user input (possible XSS)", "high", "xss"),
                (r'<script.*\$_(GET|POST|REQUEST|COOKIE)', "Script tag with user input", "high", "xss"),
                (r'onclick\s*=\s*["\'].*\$_(GET|POST|REQUEST|COOKIE)', "Event handler with user input", "high", "xss"),
                (r'onload\s*=\s*["\'].*\$_(GET|POST|REQUEST|COOKIE)', "Event handler with user input", "high", "xss"),
                
                # File inclusion vulnerabilities (RFI/LFI)
                (r'\binclude\s*\$', "Dynamic include/require (possible file inclusion)", "high", "file_inclusion"),
                (r'\brequire\s*\$', "Dynamic include/require (possible file inclusion)", "high", "file_inclusion"),
                (r'\binclude_once\s*\$', "Dynamic include_once (possible file inclusion)", "high", "file_inclusion"),
                (r'\brequire_once\s*\$', "Dynamic require_once (possible file inclusion)", "high", "file_inclusion"),
                (r'\$_(GET|POST|REQUEST|COOKIE)\s*\[.*\].*include', "User input in include statement", "high", "file_inclusion"),
                (r'\$_(GET|POST|REQUEST|COOKIE)\s*\[.*\].*require', "User input in require statement", "high", "file_inclusion"),
                (r'\.\./', "Path traversal pattern (../)", "medium", "file_inclusion"),
                (r'\.\.\\', "Path traversal pattern (..\\)", "medium", "file_inclusion"),
                (r'http://.*include', "Remote file inclusion pattern", "high", "file_inclusion"),
                (r'https://.*include', "Remote file inclusion pattern", "high", "file_inclusion"),
                (r'ftp://.*include', "Remote file inclusion pattern", "high", "file_inclusion"),
                
                # Deserialization vulnerabilities
                (r'\bunserialize\s*\(', "Use of unserialize() (unsafe deserialization)", "high", "deserialization"),
                (r'\$_(GET|POST|REQUEST|COOKIE)\s*\[.*\].*unserialize', "User input in unserialize", "high", "deserialization"),
                
                # Input validation issues
                (r'\$_(GET|POST|REQUEST|COOKIE)\s*\[.*\]', "Direct use of user input (possible injection)", "high", "input_validation"),
                (r'\$HTTP_(GET|POST|ENV|RAW_POST|POST_FILES)_VARS', "Use of deprecated HTTP_*_VARS (possible injection)", "medium", "input_validation"),
                
                # CSRF vulnerabilities
                (r'<form.*method\s*=\s*["\']post["\']', "Form without CSRF protection", "medium", "csrf"),
                (r'<form.*method\s*=\s*["\']get["\']', "Form without CSRF protection", "low", "csrf"),
                
                # LDAP injection
                (r'ldap_search\s*\(.*\$_(GET|POST|REQUEST|COOKIE)', "LDAP search with user input", "high", "ldap_injection"),
                (r'ldap_bind\s*\(.*\$_(GET|POST|REQUEST|COOKIE)', "LDAP bind with user input", "high", "ldap_injection"),
                
                # XML vulnerabilities
                (r'simplexml_load_string\s*\(.*\$_(GET|POST|REQUEST|COOKIE)', "XML parsing with user input", "medium", "xxe"),
                (r'DOMDocument.*loadXML\s*\(.*\$_(GET|POST|REQUEST|COOKIE)', "XML parsing with user input", "medium", "xxe"),
                
                # Hardcoded secrets
                (r'password\s*=\s*["\"][^"\"]+["\"]', "Hardcoded password", "high", "hardcoded_secret"),
                (r'secret\s*=\s*["\"][^"\"]+["\"]', "Hardcoded secret", "high", "hardcoded_secret"),
                (r'api_key\s*=\s*["\"][^"\"]+["\"]', "Hardcoded API key", "high", "hardcoded_secret"),
                (r'token\s*=\s*["\"][^"\"]+["\"]', "Hardcoded token", "high", "hardcoded_secret"),
                (r'private_key\s*=\s*["\"][^"\"]+["\"]', "Hardcoded private key", "high", "hardcoded_secret"),
            ],
            'javascript': [
                # Code execution vulnerabilities
                (r'eval\s*\(', "Use of eval() function", "high", "code_vulnerability"),
                (r'Function\s*\(', "Use of Function constructor", "high", "code_vulnerability"),
                (r'new\s+Function\s*\(', "Use of new Function()", "high", "code_vulnerability"),
                (r'setTimeout\s*\(.*["\'].*["\']', "setTimeout with string (possible code injection)", "high", "code_vulnerability"),
                (r'setInterval\s*\(.*["\'].*["\']', "setInterval with string (possible code injection)", "high", "code_vulnerability"),
                
                # XSS vulnerabilities
                (r'document\.write\s*\(', "Use of document.write() (possible XSS)", "medium", "xss"),
                (r'innerHTML\s*=', "Assignment to innerHTML (possible XSS)", "medium", "xss"),
                (r'outerHTML\s*=', "Assignment to outerHTML (possible XSS)", "medium", "xss"),
                (r'insertAdjacentHTML\s*\(', "Use of insertAdjacentHTML (possible XSS)", "medium", "xss"),
                (r'document\.createElement\s*\(.*[+].*\)', "Dynamic element creation with string concatenation", "medium", "xss"),
                (r'location\.href\s*=\s*.*[+].*', "Location assignment with string concatenation", "medium", "xss"),
                (r'window\.open\s*\(.*[+].*\)', "Window.open with string concatenation", "medium", "xss"),
                (r'<script.*[+].*</script>', "Dynamic script tag creation", "high", "xss"),
                (r'onclick\s*=\s*["\'].*[+].*["\']', "Event handler with string concatenation", "medium", "xss"),
                (r'onload\s*=\s*["\'].*[+].*["\']', "Event handler with string concatenation", "medium", "xss"),
                (r'onerror\s*=\s*["\'].*[+].*["\']', "Event handler with string concatenation", "medium", "xss"),
                
                # DOM-based vulnerabilities
                (r'location\.hash', "Use of location.hash (possible open redirect)", "low", "code_vulnerability"),
                (r'location\.search', "Use of location.search without validation", "medium", "code_vulnerability"),
                (r'document\.URL', "Use of document.URL without validation", "medium", "code_vulnerability"),
                (r'document\.referrer', "Use of document.referrer without validation", "medium", "code_vulnerability"),
                (r'window\.name', "Use of window.name without validation", "medium", "code_vulnerability"),
                
                # Client-side storage vulnerabilities
                (r'localStorage\.setItem\s*\(', "Writing to localStorage (possible sensitive data storage)", "medium", "code_vulnerability"),
                (r'sessionStorage\.setItem\s*\(', "Writing to sessionStorage (possible sensitive data storage)", "medium", "code_vulnerability"),
                (r'localStorage\.setItem\s*\(.*password', "Storing password in localStorage", "high", "code_vulnerability"),
                (r'sessionStorage\.setItem\s*\(.*password', "Storing password in sessionStorage", "high", "code_vulnerability"),
                
                # JSON vulnerabilities
                (r'JSON\.parse\s*\(.*[+].*\)', "JSON.parse with string concatenation", "medium", "code_vulnerability"),
                (r'JSON\.stringify\s*\(.*[+].*\)', "JSON.stringify with string concatenation", "low", "code_vulnerability"),
                
                # HTTP/Web vulnerabilities
                (r'fetch\s*\(.*[+].*\)', "Fetch with string concatenation (possible SSRF)", "medium", "ssrf"),
                (r'XMLHttpRequest.*open\s*\(.*[+].*\)', "XMLHttpRequest with string concatenation", "medium", "ssrf"),
                (r'axios\.get\s*\(.*[+].*\)', "Axios request with string concatenation", "medium", "ssrf"),
                (r'axios\.post\s*\(.*[+].*\)', "Axios request with string concatenation", "medium", "ssrf"),
                
                # Crypto vulnerabilities
                (r'Math\.random\s*\(', "Use of Math.random() for security purposes", "medium", "code_vulnerability"),
                (r'crypto\.getRandomValues\s*\(', "Use of crypto.getRandomValues() (check implementation)", "low", "code_vulnerability"),
                
                # Hardcoded secrets
                (r'password\s*[:=]\s*["\"][^"\"]+["\"]', "Hardcoded password", "high", "hardcoded_secret"),
                (r'secret\s*[:=]\s*["\"][^"\"]+["\"]', "Hardcoded secret", "high", "hardcoded_secret"),
                (r'apiKey\s*[:=]\s*["\"][^"\"]+["\"]', "Hardcoded API key", "high", "hardcoded_secret"),
                (r'token\s*[:=]\s*["\"][^"\"]+["\"]', "Hardcoded token", "high", "hardcoded_secret"),
                (r'privateKey\s*[:=]\s*["\"][^"\"]+["\"]', "Hardcoded private key", "high", "hardcoded_secret"),
                (r'accessToken\s*[:=]\s*["\"][^"\"]+["\"]', "Hardcoded access token", "high", "hardcoded_secret"),
            ],
            'go': [
                # Command execution vulnerabilities
                (r'os\.Exec\s*\(', "Use of os.Exec() (command execution)", "high", "code_vulnerability"),
                (r'os\.System\s*\(', "Use of os.System() (command execution)", "high", "code_vulnerability"),
                (r'\bexec\.Command\s*\(', "Use of exec.Command() (command execution)", "high", "code_vulnerability"),
                (r'\bexec\.LookPath\s*\(', "Use of exec.LookPath() (command execution)", "medium", "code_vulnerability"),
                
                # SQL Injection patterns
                (r'db\.Query\s*\(.*[+].*\)', "SQL query with string concatenation", "high", "sql_injection"),
                (r'db\.Exec\s*\(.*[+].*\)', "SQL execution with string concatenation", "high", "sql_injection"),
                (r'db\.QueryRow\s*\(.*[+].*\)', "SQL query with string concatenation", "high", "sql_injection"),
                (r'SELECT.*[+].*FROM', "SQL query with string concatenation", "high", "sql_injection"),
                (r'INSERT.*[+].*INTO', "SQL INSERT with string concatenation", "high", "sql_injection"),
                (r'UPDATE.*[+].*SET', "SQL UPDATE with string concatenation", "high", "sql_injection"),
                (r'DELETE.*[+].*FROM', "SQL DELETE with string concatenation", "high", "sql_injection"),
                
                # Format string vulnerabilities
                (r'\bfmt\.Sprintf\s*\(.*[+].*\)', "Possible format string vulnerability in fmt.Sprintf", "medium", "code_vulnerability"),
                (r'\bfmt\.Printf\s*\(.*[+].*\)', "Possible format string vulnerability in fmt.Printf", "medium", "code_vulnerability"),
                (r'\bfmt\.Fprintf\s*\(.*[+].*\)', "Possible format string vulnerability in fmt.Fprintf", "medium", "code_vulnerability"),
                
                # HTTP/Web vulnerabilities
                (r'\bhttp\.ListenAndServe\s*\(', "Use of http.ListenAndServe() without TLS", "medium", "code_vulnerability"),
                (r'\bhttp\.Get\s*\(.*[+].*\)', "HTTP GET with string concatenation (possible SSRF)", "medium", "ssrf"),
                (r'\bhttp\.Post\s*\(.*[+].*\)', "HTTP POST with string concatenation (possible SSRF)", "medium", "ssrf"),
                (r'\bhttp\.Client.*Do\s*\(.*[+].*\)', "HTTP request with string concatenation", "medium", "ssrf"),
                
                # File operations vulnerabilities
                (r'\bos\.Open\s*\(.*[+].*\)', "File open with string concatenation (possible path traversal)", "medium", "path_traversal"),
                (r'\bioutil\.ReadFile\s*\(.*[+].*\)', "File read with string concatenation", "medium", "path_traversal"),
                (r'\bioutil\.WriteFile\s*\(.*[+].*\)', "File write with string concatenation", "medium", "path_traversal"),
                (r'\.\./', "Path traversal pattern (../)", "medium", "path_traversal"),
                
                # Template vulnerabilities
                (r'\btemplate\.ParseFiles\s*\(.*[+].*\)', "Template parsing with string concatenation", "medium", "code_vulnerability"),
                (r'\btemplate\.ParseGlob\s*\(.*[+].*\)', "Template parsing with string concatenation", "medium", "code_vulnerability"),
                
                # Crypto vulnerabilities
                (r'\bcrypto/rand\.Read\s*\(', "Use of crypto/rand.Read (check implementation)", "low", "code_vulnerability"),
                (r'\bmath/rand\.', "Use of math/rand for security purposes", "high", "code_vulnerability"),
                
                # Hardcoded secrets
                (r'password\s*:=\s*["\"][^"\"]+["\"]', "Hardcoded password", "high", "hardcoded_secret"),
                (r'secret\s*:=\s*["\"][^"\"]+["\"]', "Hardcoded secret", "high", "hardcoded_secret"),
                (r'apiKey\s*:=\s*["\"][^"\"]+["\"]', "Hardcoded API key", "high", "hardcoded_secret"),
                (r'token\s*:=\s*["\"][^"\"]+["\"]', "Hardcoded token", "high", "hardcoded_secret"),
                (r'privateKey\s*:=\s*["\"][^"\"]+["\"]', "Hardcoded private key", "high", "hardcoded_secret"),
                (r'accessToken\s*:=\s*["\"][^"\"]+["\"]', "Hardcoded access token", "high", "hardcoded_secret"),
            ],
            'java': [
                # Command execution vulnerabilities
                (r'Runtime\.getRuntime\(\)\.exec\s*\(', "Command execution via Runtime.exec()", "high", "code_vulnerability"),
                (r'ProcessBuilder\s*\(', "Use of ProcessBuilder (command execution)", "high", "code_vulnerability"),
                (r'Process\.start\s*\(', "Process execution", "high", "code_vulnerability"),
                
                # SQL Injection patterns
                (r'Statement\.executeQuery\s*\(.*[+].*\)', "SQL query with string concatenation", "high", "sql_injection"),
                (r'Statement\.executeUpdate\s*\(.*[+].*\)', "SQL execution with string concatenation", "high", "sql_injection"),
                (r'Statement\.execute\s*\(.*[+].*\)', "SQL execution with string concatenation", "high", "sql_injection"),
                (r'SELECT.*[+].*FROM', "SQL query with string concatenation", "high", "sql_injection"),
                (r'INSERT.*[+].*INTO', "SQL INSERT with string concatenation", "high", "sql_injection"),
                (r'UPDATE.*[+].*SET', "SQL UPDATE with string concatenation", "high", "sql_injection"),
                (r'DELETE.*[+].*FROM', "SQL DELETE with string concatenation", "high", "sql_injection"),
                
                # Deserialization vulnerabilities
                (r'ObjectInputStream.*readObject\s*\(', "Object deserialization (unsafe)", "high", "deserialization"),
                (r'XMLDecoder.*readObject\s*\(', "XML deserialization (unsafe)", "high", "deserialization"),
                (r'XStream.*fromXML\s*\(', "XStream deserialization (unsafe)", "high", "deserialization"),
                
                # File operations vulnerabilities
                (r'FileInputStream\s*\(.*[+].*\)', "File input with string concatenation", "medium", "path_traversal"),
                (r'FileOutputStream\s*\(.*[+].*\)', "File output with string concatenation", "medium", "path_traversal"),
                (r'FileReader\s*\(.*[+].*\)', "File reader with string concatenation", "medium", "path_traversal"),
                (r'FileWriter\s*\(.*[+].*\)', "File writer with string concatenation", "medium", "path_traversal"),
                (r'\.\./', "Path traversal pattern (../)", "medium", "path_traversal"),
                
                # HTTP/Web vulnerabilities
                (r'URLConnection.*openConnection\s*\(.*[+].*\)', "URL connection with string concatenation", "medium", "ssrf"),
                (r'HttpURLConnection.*openConnection\s*\(.*[+].*\)', "HTTP connection with string concatenation", "medium", "ssrf"),
                (r'HttpClient.*execute\s*\(.*[+].*\)', "HTTP client with string concatenation", "medium", "ssrf"),
                
                # XML vulnerabilities
                (r'DocumentBuilder.*parse\s*\(.*[+].*\)', "XML parsing with string concatenation", "medium", "xxe"),
                (r'SAXParser.*parse\s*\(.*[+].*\)', "XML parsing with string concatenation", "medium", "xxe"),
                (r'XMLReader.*parse\s*\(.*[+].*\)', "XML parsing with string concatenation", "medium", "xxe"),
                
                # LDAP injection
                (r'DirContext.*search\s*\(.*[+].*\)', "LDAP search with string concatenation", "high", "ldap_injection"),
                (r'LdapContext.*search\s*\(.*[+].*\)', "LDAP search with string concatenation", "high", "ldap_injection"),
                
                # Hardcoded secrets
                (r'password\s*=\s*["\"][^"\"]+["\"]', "Hardcoded password", "high", "hardcoded_secret"),
                (r'secret\s*=\s*["\"][^"\"]+["\"]', "Hardcoded secret", "high", "hardcoded_secret"),
                (r'apiKey\s*=\s*["\"][^"\"]+["\"]', "Hardcoded API key", "high", "hardcoded_secret"),
                (r'token\s*=\s*["\"][^"\"]+["\"]', "Hardcoded token", "high", "hardcoded_secret"),
                (r'privateKey\s*=\s*["\"][^"\"]+["\"]', "Hardcoded private key", "high", "hardcoded_secret"),
            ],
            'csharp': [
                # Command execution vulnerabilities
                (r'Process\.Start\s*\(', "Process execution", "high", "code_vulnerability"),
                (r'ProcessStartInfo\s*\(', "Process execution configuration", "high", "code_vulnerability"),
                (r'System\.Diagnostics\.Process', "Process execution", "high", "code_vulnerability"),
                
                # SQL Injection patterns
                (r'SqlCommand.*CommandText\s*=.*[+].*', "SQL command with string concatenation", "high", "sql_injection"),
                (r'ExecuteReader\s*\(.*[+].*\)', "SQL execution with string concatenation", "high", "sql_injection"),
                (r'ExecuteNonQuery\s*\(.*[+].*\)', "SQL execution with string concatenation", "high", "sql_injection"),
                (r'ExecuteScalar\s*\(.*[+].*\)', "SQL execution with string concatenation", "high", "sql_injection"),
                (r'SELECT.*[+].*FROM', "SQL query with string concatenation", "high", "sql_injection"),
                (r'INSERT.*[+].*INTO', "SQL INSERT with string concatenation", "high", "sql_injection"),
                (r'UPDATE.*[+].*SET', "SQL UPDATE with string concatenation", "high", "sql_injection"),
                (r'DELETE.*[+].*FROM', "SQL DELETE with string concatenation", "high", "sql_injection"),
                
                # Deserialization vulnerabilities
                (r'BinaryFormatter.*Deserialize\s*\(', "Binary deserialization (unsafe)", "high", "deserialization"),
                (r'SoapFormatter.*Deserialize\s*\(', "SOAP deserialization (unsafe)", "high", "deserialization"),
                (r'XmlSerializer.*Deserialize\s*\(', "XML deserialization (check configuration)", "medium", "deserialization"),
                (r'DataContractSerializer.*ReadObject\s*\(', "Data contract deserialization", "medium", "deserialization"),
                
                # File operations vulnerabilities
                (r'File\.Open\s*\(.*[+].*\)', "File open with string concatenation", "medium", "path_traversal"),
                (r'File\.ReadAllText\s*\(.*[+].*\)', "File read with string concatenation", "medium", "path_traversal"),
                (r'File\.WriteAllText\s*\(.*[+].*\)', "File write with string concatenation", "medium", "path_traversal"),
                (r'FileStream\s*\(.*[+].*\)', "File stream with string concatenation", "medium", "path_traversal"),
                (r'\.\./', "Path traversal pattern (../)", "medium", "path_traversal"),
                
                # HTTP/Web vulnerabilities
                (r'WebRequest\.Create\s*\(.*[+].*\)', "Web request with string concatenation", "medium", "ssrf"),
                (r'HttpWebRequest.*Create\s*\(.*[+].*\)', "HTTP request with string concatenation", "medium", "ssrf"),
                (r'HttpClient.*GetAsync\s*\(.*[+].*\)', "HTTP client with string concatenation", "medium", "ssrf"),
                (r'HttpClient.*PostAsync\s*\(.*[+].*\)', "HTTP client with string concatenation", "medium", "ssrf"),
                
                # XML vulnerabilities
                (r'XmlDocument.*Load\s*\(.*[+].*\)', "XML document loading with string concatenation", "medium", "xxe"),
                (r'XDocument.*Load\s*\(.*[+].*\)', "XML document loading with string concatenation", "medium", "xxe"),
                (r'XmlReader.*Create\s*\(.*[+].*\)', "XML reader with string concatenation", "medium", "xxe"),
                
                # Hardcoded secrets
                (r'password\s*=\s*["\"][^"\"]+["\"]', "Hardcoded password", "high", "hardcoded_secret"),
                (r'secret\s*=\s*["\"][^"\"]+["\"]', "Hardcoded secret", "high", "hardcoded_secret"),
                (r'apiKey\s*=\s*["\"][^"\"]+["\"]', "Hardcoded API key", "high", "hardcoded_secret"),
                (r'token\s*=\s*["\"][^"\"]+["\"]', "Hardcoded token", "high", "hardcoded_secret"),
                (r'privateKey\s*=\s*["\"][^"\"]+["\"]', "Hardcoded private key", "high", "hardcoded_secret"),
            ],
            'ruby': [
                # Command execution vulnerabilities
                (r'system\s*\(', "Command execution via system()", "high", "code_vulnerability"),
                (r'exec\s*\(', "Command execution via exec()", "high", "code_vulnerability"),
                (r'`.*`', "Command execution via backticks", "high", "code_vulnerability"),
                (r'%x\{.*\}', "Command execution via %x", "high", "code_vulnerability"),
                (r'IO\.popen\s*\(', "Command execution via IO.popen", "high", "code_vulnerability"),
                
                # SQL Injection patterns
                (r'execute\s*\(.*[+].*\)', "SQL execution with string concatenation", "high", "sql_injection"),
                (r'query\s*\(.*[+].*\)', "SQL query with string concatenation", "high", "sql_injection"),
                (r'SELECT.*[+].*FROM', "SQL query with string concatenation", "high", "sql_injection"),
                (r'INSERT.*[+].*INTO', "SQL INSERT with string concatenation", "high", "sql_injection"),
                (r'UPDATE.*[+].*SET', "SQL UPDATE with string concatenation", "high", "sql_injection"),
                (r'DELETE.*[+].*FROM', "SQL DELETE with string concatenation", "high", "sql_injection"),
                
                # File operations vulnerabilities
                (r'File\.open\s*\(.*[+].*\)', "File open with string concatenation", "medium", "path_traversal"),
                (r'File\.read\s*\(.*[+].*\)', "File read with string concatenation", "medium", "path_traversal"),
                (r'File\.write\s*\(.*[+].*\)', "File write with string concatenation", "medium", "path_traversal"),
                (r'\.\./', "Path traversal pattern (../)", "medium", "path_traversal"),
                
                # HTTP/Web vulnerabilities
                (r'Net::HTTP\.get\s*\(.*[+].*\)', "HTTP GET with string concatenation", "medium", "ssrf"),
                (r'Net::HTTP\.post\s*\(.*[+].*\)', "HTTP POST with string concatenation", "medium", "ssrf"),
                (r'URI\.open\s*\(.*[+].*\)', "URI open with string concatenation", "medium", "ssrf"),
                
                # Deserialization vulnerabilities
                (r'Marshal\.load\s*\(', "Marshal deserialization (unsafe)", "high", "deserialization"),
                (r'YAML\.load\s*\(', "YAML deserialization (unsafe)", "high", "deserialization"),
                (r'JSON\.parse\s*\(.*[+].*\)', "JSON parsing with string concatenation", "medium", "deserialization"),
                
                # Hardcoded secrets
                (r'password\s*=\s*["\"][^"\"]+["\"]', "Hardcoded password", "high", "hardcoded_secret"),
                (r'secret\s*=\s*["\"][^"\"]+["\"]', "Hardcoded secret", "high", "hardcoded_secret"),
                (r'api_key\s*=\s*["\"][^"\"]+["\"]', "Hardcoded API key", "high", "hardcoded_secret"),
                (r'token\s*=\s*["\"][^"\"]+["\"]', "Hardcoded token", "high", "hardcoded_secret"),
                (r'private_key\s*=\s*["\"][^"\"]+["\"]', "Hardcoded private key", "high", "hardcoded_secret"),
            ],
            'html': [
                # XSS vulnerabilities
                (r'<script.*[+].*</script>', "Dynamic script tag creation", "high", "xss"),
                (r'onclick\s*=\s*["\'].*[+].*["\']', "Event handler with string concatenation", "medium", "xss"),
                (r'onload\s*=\s*["\'].*[+].*["\']', "Event handler with string concatenation", "medium", "xss"),
                (r'onerror\s*=\s*["\'].*[+].*["\']', "Event handler with string concatenation", "medium", "xss"),
                (r'onmouseover\s*=\s*["\'].*[+].*["\']', "Event handler with string concatenation", "medium", "xss"),
                (r'<iframe.*src\s*=\s*["\'].*[+].*["\']', "Iframe with dynamic source", "medium", "xss"),
                (r'<img.*src\s*=\s*["\'].*[+].*["\']', "Image with dynamic source", "low", "xss"),
                (r'<a.*href\s*=\s*["\'].*[+].*["\']', "Link with dynamic href", "medium", "xss"),
                
                # CSRF vulnerabilities
                (r'<form.*method\s*=\s*["\']post["\']', "Form without CSRF protection", "medium", "csrf"),
                (r'<form.*method\s*=\s*["\']get["\']', "Form without CSRF protection", "low", "csrf"),
                
                # Open redirect vulnerabilities
                (r'location\.href\s*=\s*.*[+].*', "Location assignment with string concatenation", "medium", "open_redirect"),
                (r'window\.location\s*=\s*.*[+].*', "Window location with string concatenation", "medium", "open_redirect"),
                (r'<meta.*http-equiv\s*=\s*["\']refresh["\'].*url\s*=\s*.*[+].*', "Meta refresh with string concatenation", "medium", "open_redirect"),
            ],
            'xml': [
                # XXE vulnerabilities
                (r'<!DOCTYPE.*SYSTEM\s*["\'].*["\']', "External entity declaration", "high", "xxe"),
                (r'<!ENTITY.*SYSTEM\s*["\'].*["\']', "External entity definition", "high", "xxe"),
                (r'<!ENTITY.*PUBLIC\s*["\'].*["\']', "Public entity definition", "medium", "xxe"),
                (r'%[a-zA-Z_][a-zA-Z0-9_]*;', "Parameter entity reference", "medium", "xxe"),
                (r'&[a-zA-Z_][a-zA-Z0-9_]*;', "General entity reference", "low", "xxe"),
                
                # XML injection
                (r'<.*[+].*>', "XML tag with string concatenation", "medium", "xml_injection"),
                (r'<.*>.*[+].*</.*>', "XML content with string concatenation", "medium", "xml_injection"),
            ],
        }
        # FIX: Replace double backslashes with single backslashes in all patterns
        for lang in language_patterns:
            language_patterns[lang] = [
                (re.sub(r'\\\\', r'\\', p[0]), *p[1:]) if isinstance(p[0], str) else p
                for p in language_patterns[lang]
            ]
        for lang, exts in language_extensions.items():
            for ext in exts:
                findings.extend(self._scan_with_patterns(f'*{ext}', language_patterns[lang], lang=lang))
        return findings

    def _generate_summary(self):
        """Generate summary of findings by severity."""
        total_findings = len(self.results["findings"])
        high = len([f for f in self.results["findings"] if f["severity"] == "high"])
        medium = len([f for f in self.results["findings"] if f["severity"] == "medium"])
        low = len([f for f in self.results["findings"] if f["severity"] == "low"])
        self.results["summary"] = {
            "total_findings": total_findings,
            "high": high,
            "medium": medium,
            "low": low,
            "scan_methods": self.results["scan_methods"]
        }

    def save_results(self, output_file: str = ""):
        """Save scan results to a JSON file."""
        if not output_file:
            output_file = str(Path(__file__).parent / "sast_scan_results.json")
        try:
            with open(output_file, 'w', encoding='utf-8') as f:
                json.dump(self.results, f, indent=2)
            print(f"💾 Results saved to: {output_file}")
        except Exception as e:
            logging.error(f"Error saving results: {e}")

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="SAST & Secrets Scanner")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--file", type=str, help="Scan a specific file for vulnerabilities")
    group.add_argument("--dir", type=str, help="Scan a specific directory for vulnerabilities")
    parser.add_argument("--output", type=str, default="", help="Output file for results (default: sast_scan_results.json)")
    parser.add_argument("--output-dir", type=str, default="", help="Directory to save the results file in")
    parser.add_argument("--path", nargs="?", default=".", help="Path to the project to scan (default: current directory)")
    args = parser.parse_args()

    # Determine scan target
    if args.file:
        scan_path = args.file
    elif args.dir:
        scan_path = args.dir
    else:
        scan_path = args.path

    scanner = SASTScanner(scan_path)
    scanner.scan_project()

    # Determine output file path
    output_file = args.output
    if args.output_dir:
        output_dir = Path(args.output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        if not output_file:
            output_file = output_dir / "sast_scan_results.json"
        else:
            output_file = output_dir / Path(output_file).name
    scanner.save_results(str(output_file) if output_file else "") 
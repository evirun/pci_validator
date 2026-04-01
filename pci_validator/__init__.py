"""
pci_validator
=============
PCI DSS v4.0 Requirement 1 Segmentation Validator

Public surface
--------------
Classes
  PCISegmentationValidator  core orchestrator
  RuleEngine                config-driven rule loader
  GraphBuilder              directed adjacency graph from SG rules
  TransitiveAnalyser        BFS indirect-path detector

Data models
  ValidationResult, Violation, ServiceCompliance
  Severity, ViolationStatus

Exceptions
  InputValidationError      raised on malformed security-group input

Loaders
  load_security_groups, load_justifications, load_rules_config

Reporters
  print_cli_report, generate_html_report
"""
from .validator import (
    PCISegmentationValidator,
    RuleEngine,
    GraphBuilder,
    TransitiveAnalyser,
    ValidationResult,
    Violation,
    ServiceCompliance,
    Severity,
    ViolationStatus,
    InputValidationError,
    validate_security_groups,
)
from .loaders import load_security_groups, load_justifications, load_rules_config
from .reporter import print_cli_report, generate_html_report

__all__ = [
    # Classes
    "PCISegmentationValidator",
    "RuleEngine",
    "GraphBuilder",
    "TransitiveAnalyser",
    # Models
    "ValidationResult",
    "Violation",
    "ServiceCompliance",
    "Severity",
    "ViolationStatus",
    # Exceptions
    "InputValidationError",
    # Validation helper (used in tests)
    "validate_security_groups",
    # Loaders
    "load_security_groups",
    "load_justifications",
    "load_rules_config",
    # Reporters
    "print_cli_report",
    "generate_html_report",
]

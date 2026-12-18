"""
BreachSim — Breach and Attack Simulation Platform
Setup configuration.
"""

from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="breachsim",
    version="1.0.0",
    author="Edward Marez",
    description="Breach and Attack Simulation Platform — MITRE ATT&CK coverage, gap analysis, and vendor-specific remediation",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/edwardmarez/breachsim",
    packages=find_packages(),
    package_data={
        "breachsim": [
            "library/threats/*.json",
            "library/scenarios/*.json",
            "controls/profiles/*.json",
            "controls/vendors/*.json",
            "reporting/templates/*.html",
        ]
    },
    python_requires=">=3.8",
    install_requires=[
        "pyyaml>=6.0",
        "jinja2>=3.1.6",
    ],
    extras_require={
        "dev": ["pytest>=7.0.0"],
    },
    entry_points={
        "console_scripts": [
            "breachsim=breachsim.main:main",
        ]
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Topic :: Security",
        "Topic :: Software Development :: Testing",
        "Intended Audience :: Information Technology",
        "Development Status :: 5 - Production/Stable",
    ],
    keywords="breach attack simulation BAS MITRE ATT&CK security testing red team",
)

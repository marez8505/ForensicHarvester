"""
ForensicHarvester setup.py
Supports both legacy `pip install .` and `python setup.py install`.
For modern editable installs: pip install -e .
"""

from pathlib import Path
from setuptools import setup, find_packages

HERE = Path(__file__).parent
LONG_DESCRIPTION = (HERE / "README.md").read_text(encoding="utf-8")

setup(
    name="forensic-harvester",
    version="1.0.0",
    author="ForensicHarvester Contributors",
    author_email="forensic@example.com",
    description="Digital evidence acquisition and file carving tool for forensic investigators",
    long_description=LONG_DESCRIPTION,
    long_description_content_type="text/markdown",
    url="https://github.com/yourusername/ForensicHarvester",
    project_urls={
        "Bug Reports": "https://github.com/yourusername/ForensicHarvester/issues",
        "Source":      "https://github.com/yourusername/ForensicHarvester",
    },
    license="MIT",
    packages=find_packages(exclude=["tests*", "sample_data*"]),
    python_requires=">=3.8",
    install_requires=[
        "Pillow>=9.0.0",
        "Jinja2>=3.0.0",
    ],
    extras_require={
        "magic": ["python-magic>=0.4.27"],
        "dev": [
            "pytest>=7.0.0",
            "coverage>=7.0.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "forensic-harvester=forensic_harvester.main:main",
            "fharvest=forensic_harvester.main:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "Intended Audience :: Science/Research",
        "Topic :: Security",
        "Topic :: System :: Filesystems",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Operating System :: OS Independent",
    ],
    keywords=[
        "forensics", "digital-forensics", "file-carving", "evidence",
        "hash", "exif", "incident-response", "cybersecurity", "anti-forensics"
    ],
)

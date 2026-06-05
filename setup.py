from setuptools import setup, find_packages

setup(
    name="home-network-scanner",
    version="2.1.0",
    description="Home Network Vulnerability Scanner — Discover, assess and monitor your home network",
    long_description=open("README.md").read(),
    long_description_content_type="text/markdown",
    author="Bandari Trisha",
    url="https://github.com/trishab0807-lgtm/home-network-scanner",
    license="MIT",
    python_requires=">=3.8",
    packages=find_packages(),
    install_requires=[
        "requests>=2.28.0",
        "colorama>=0.4.6",
    ],
    extras_require={
        "dev": ["pytest>=7.4.0", "pytest-cov>=4.1.0"]
    },
    entry_points={
        "console_scripts": [
            "hns-scan=scripts.scanner:main",
            "hns-monitor=scripts.network_monitor:run_monitor",
            "hns-cve=scripts.cve_lookup:main",
        ]
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Topic :: Security",
        "Topic :: System :: Networking :: Monitoring",
    ],
)

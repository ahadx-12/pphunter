from setuptools import setup, find_packages

setup(
    name="pphunter",
    version="0.1.0",
    description="Prototype Pollution Intelligence Scanner",
    author="FaustShield Research",
    packages=find_packages(),
    python_requires=">=3.11",
    install_requires=[
        "playwright>=1.40.0",
        "httpx>=0.27.0",
        "rich>=13.0.0",
        "pytest>=8.0.0",
        "pytest-asyncio>=0.23.0",
        "semver>=3.0.0",
        "anthropic>=0.25.0",
    ],
    entry_points={
        "console_scripts": [
            "pphunter=pphunter.cli:main",
        ],
    },
)

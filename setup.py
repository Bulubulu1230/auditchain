from setuptools import setup, find_packages

setup(
    name="auditchain",
    version="1.0.0",
    description="AI-powered smart contract security auditor with deep reasoning chain analysis",
    author="Bulubulu1230",
    url="https://github.com/Bulubulu1230/auditchain",
    packages=find_packages(),
    python_requires=">=3.10",
    install_requires=["httpx>=0.27.0", "pyyaml>=6.0", "pydantic>=2.0"],
    keywords="security, smart-contract, audit, blockchain, web3, ethereum, solidity, ai",
)

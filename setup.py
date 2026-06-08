from setuptools import setup, find_packages

setup(
    name="formalverify",
    version="0.1.0",
    description="智能合约形式化验证安全分析平台",
    packages=find_packages(),
    python_requires=">=3.9",
    install_requires=[
        "z3-solver>=4.12.0",
        "flask>=3.0.0",
        "flask-cors>=4.0.0",
        "py-solc-x>=2.0.0",
        "click>=8.1.0",
        "networkx>=3.0.0",
        "pydantic>=2.0.0",
    ],
    entry_points={
        "console_scripts": [
            "formalverify=formalverify.cli.main:main",
        ],
    },
)

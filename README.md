# PE-Manual-Mapper
Custom C++ PE Manual Mapper built from scratch for Windows Internals research

> **Work in Progress** — Active development project focused on reimplementing core Windows Loader mechanisms step by step, verified dynamically in `x64dbg`.

## Overview

This project explores the Portable Executable (PE) format and Windows memory management by manually mapping a DLL into a target process without relying on `LoadLibrary`. The emphasis is on defensive parsing (integer overflow checks, bounds validation, strict aliasing safety) and understanding every transformation applied to a PE image between disk and RAM.

## Environment

- **Language:** Modern C++ (MSVC)
- **Target Architecture:** This project supports both **x86** and **x64** architectures. selected at **compile-time**
- **Validation Tools:** x32dbg/x64dbg * 

## Disclaimer

Built strictly for educational purposes and Windows Internals / reverse engineering study on local test environments.

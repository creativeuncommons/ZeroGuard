#!/usr/bin/env python3
"""
ZeroGuard CLI runner
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from zeroguard import main

if __name__ == "__main__":
    main()

"""Dispatch the shell's fixed module/action calls after loading its context."""

import importlib
import sys

from boxsteward.context import load

load()
module_name, action = sys.argv[1:3]
sys.argv = [module_name, *sys.argv[3:]]
module = importlib.import_module("boxsteward." + module_name)
getattr(module, action)()

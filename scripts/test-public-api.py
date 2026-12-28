#!/usr/bin/env python3
"""The program and the mobile hosts use the engine's public headers only."""
import re
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
engine = Path(sys.argv[1]) if len(sys.argv) > 1 else root / 'fastwire'
internal = {p.name for d in ('src', 'core') for p in (engine / d).rglob('*.h')}
users = [p for d in ('app', 'common', 'android/jni') for p in sorted((root / d).glob('*.[ch]'))]
errors = [f'{path.relative_to(root)} includes the internal header {name}'
          for path in users
          for name in re.findall(r'^\s*#\s*include\s*"([^"]+)"', path.read_text(encoding='utf-8'), flags=re.M)
          if Path(name).name in internal]
if not internal or not users:
    errors.append('nothing to check')
print('\n'.join(errors) or f'{len(users)} files checked')
sys.exit(bool(errors))

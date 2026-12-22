"""Put the site and the encrypted data together into one folder ready to publish.

  py assemble.py <store folder> <output folder>
"""
import os
import shutil
import sys

here = os.path.dirname(os.path.abspath(__file__))
store, out = sys.argv[1], sys.argv[2]
if os.path.exists(out):
    shutil.rmtree(out)
shutil.copytree(os.path.join(here, '..', 'site'), out)
shutil.copytree(os.path.join(store, 'data'), os.path.join(out, 'data'))
open(os.path.join(out, '.nojekyll'), 'w').close()
print('site ready in', out)

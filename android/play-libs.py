"""Play flavor only: fetch the libraries pinned in play-libs.lock, unpack them, and write the merged manifest.

usage: play-libs.py <android dir> <output dir>
"""
import hashlib
import os
import re
import sys
import urllib.request
import zipfile

here, out = sys.argv[1], sys.argv[2]
libs = os.path.join(here, 'libs')
os.makedirs(libs, exist_ok=True)
os.makedirs(os.path.join(out, 'jars'), exist_ok=True)

jars, resdirs, packages, rules = [], [], [], []
for line in open(os.path.join(here, 'play-libs.lock'), encoding='ascii'):
    if line.startswith('#') or not line.strip():
        continue
    sha, name, url = line.split()
    path = os.path.join(libs, name)
    if not os.path.exists(path):
        print('downloading', url)
        data = urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'build-tool'}), timeout=60).read()
    else:
        data = open(path, 'rb').read()
    if hashlib.sha256(data).hexdigest() != sha:
        sys.exit('checksum mismatch, not using it: ' + name)
    if not os.path.exists(path):
        open(path, 'wb').write(data)

    stem = name.rsplit('.', 1)[0]
    if name.endswith('.jar'):
        jars.append(path)
        continue
    with zipfile.ZipFile(path) as z:
        for entry in z.namelist():
            if entry == 'classes.jar' or (entry.startswith('libs/') and entry.endswith('.jar')):
                jar = os.path.join(out, 'jars', '%s-%s' % (stem, os.path.basename(entry)))
                open(jar, 'wb').write(z.read(entry))
                jars.append(jar)
            elif entry == 'proguard.txt':
                rules.append(z.read(entry).decode('utf-8', 'replace'))
        res = [e for e in z.namelist() if e.startswith('res/') and not e.endswith('/')]
        if res:
            target = os.path.join(out, 'res', stem)
            for entry in res:
                if '..' in entry.split('/'):
                    sys.exit('unsafe path in ' + name)
                dest = os.path.join(target, *entry.split('/')[1:])
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                open(dest, 'wb').write(z.read(entry))
            resdirs.append(target)
            packages.append(re.search(r'package="([^"]+)"', z.read('AndroidManifest.xml').decode('utf-8', 'replace')).group(1))

# The SDK build-tools have no manifest merger: what the libraries need is listed in play-manifest.xml.
manifest = open(os.path.join(here, 'AndroidManifest.xml'), encoding='utf-8').read()
extra = open(os.path.join(here, 'play-manifest.xml'), encoding='utf-8').read()
top = extra[extra.index('<!-- manifest -->'):extra.index('<!-- application -->')]
app = extra[extra.index('<!-- application -->'):extra.index('<!-- end -->')]
manifest = manifest.replace('    <application', top + '    <application', 1)
manifest = manifest.replace('    </application>', app + '    </application>', 1)
open(os.path.join(out, 'AndroidManifest.xml'), 'w', encoding='utf-8').write(manifest)

rules.append('-dontobfuscate\n-keep class dev.harshal.flowlink.** { *; }\n'
             '-dontwarn javax.annotation.**\n-dontwarn org.checkerframework.**\n-dontwarn com.google.errorprone.**\n'
             '-dontwarn org.jetbrains.annotations.**\n-dontwarn com.google.auto.value.**\n')
open(os.path.join(out, 'library-rules.pro'), 'w', encoding='utf-8').write('\n'.join(rules))
for filename, items in (('jars.txt', jars), ('resdirs.txt', resdirs), ('packages.txt', sorted(set(packages)))):
    open(os.path.join(out, filename), 'w', encoding='utf-8').write('\n'.join(items) + '\n')

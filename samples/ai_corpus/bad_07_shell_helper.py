# expect: SLOP011
import os
import subprocess


def compress(path):
    os.system("gzip " + path)


def list_dir(path):
    return subprocess.check_output("ls " + path, shell=True)
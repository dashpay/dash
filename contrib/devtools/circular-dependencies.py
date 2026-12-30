#!/usr/bin/env python3
# Copyright (c) 2018-2020 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

import sys
import re
from collections.abc import Iterator
from typing import Optional

MAPPING = {
    'core_read.cpp': 'core_io.cpp',
    'core_write.cpp': 'core_io.cpp',
    'evo/core_write.cpp': 'core_io.cpp',
    'evo/providertx_util.cpp': 'evo/providertx.cpp',
    'llmq/core_write.cpp': 'core_io.cpp',
    'qt/guiutil_font.cpp': 'qt/guiutil.cpp',
}

# Directories with header-based modules, where the assumption that .cpp files
# define functions and variables declared in corresponding .h files is
# incorrect.
HEADER_MODULE_PATHS = [
    'interfaces/'
]

def module_name(path):
    if path in MAPPING:
        path = MAPPING[path]
    if any(path.startswith(dirpath) for dirpath in HEADER_MODULE_PATHS):
        return path
    if path.endswith(".h"):
        return path[:-2]
    if path.endswith(".c"):
        return path[:-2]
    if path.endswith(".cpp"):
        return path[:-4]
    return None

def shortest_cycle_from(graph: dict[str, set[str]], start: str, limit: int) -> Optional[list[str]]:
    paths: dict[str, list[str]] = {start: []}
    frontier = [start]
    for _ in range(limit):
        following = []
        # Preserve the original tie-break by visiting each breadth-first layer in module order.
        for src in sorted(frontier):
            path = paths[src] + [src]
            if start in graph[src]:
                return path
            for dep in graph[src]:
                if dep not in paths:
                    paths[dep] = path
                    following.append(dep)
        if not following:
            break
        frontier = following
    return None


def find_cycles(graph: dict[str, set[str]]) -> Iterator[list[str]]:
    while graph:
        # Every module on a cycle has both an incoming and an outgoing edge.
        incoming: set[str] = set().union(*graph.values())
        keep = {module for module in incoming if graph[module]}
        if len(keep) != len(graph):
            graph = {module: graph[module] & keep for module in keep}
            continue

        best: Optional[list[str]] = None
        for module in sorted(graph):
            limit = len(best) - 1 if best else len(graph)
            cycle = shortest_cycle_from(graph, module, limit)
            if cycle:
                best = cycle
        if not best:
            return
        yield best
        graph[best[-1]].remove(best[0])


if __name__=="__main__":
    RE = re.compile("^#include <(.*)>")
    files = dict()
    deps: dict[str, set[str]] = dict()

    def handle_module(arg):
        module = module_name(arg)
        if module is None:
            print("Ignoring file %s (does not constitute module)\n" % arg)
        else:
            files[arg] = module
            deps[module] = set()

    # Iterate over files, and create list of modules
    for arg in sys.argv[1:]:
        handle_module(arg)

    def build_list_direct(arg):
        module = files[arg]
        with open(arg, 'r', encoding="utf8") as f:
            for line in f:
                match = RE.match(line)
                if match:
                    include = match.group(1)
                    included_module = module_name(include)
                    if included_module is not None and included_module in deps and included_module != module:
                        deps[module].add(included_module)


    # Iterate again, and build list of direct dependencies for each module
    # TODO: implement support for multiple include directories
    for arg in sorted(files.keys()):
        build_list_direct(arg)

    exit_code = 0
    for cycle in find_cycles(deps):
        print("Circular dependency: %s" % (" -> ".join(cycle + [cycle[0]])))
        exit_code = 1
    sys.exit(exit_code)

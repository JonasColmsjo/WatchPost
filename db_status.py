#!/usr/bin/env python3
"""Show MongoDB status across all user databases."""

from pymongo import MongoClient


def fmt_size(b):
    if b < 1024:
        return f"{b} B"
    if b < 1024 * 1024:
        return f"{b / 1024:.1f} KB"
    if b < 1024 * 1024 * 1024:
        return f"{b / (1024 * 1024):.1f} MB"
    return f"{b / (1024 * 1024 * 1024):.1f} GB"


def main():
    client = MongoClient("mongodb://127.0.0.1:27017")
    result = client.admin.command("listDatabases")
    dbs = [d for d in result["databases"] if d["name"] not in ("admin", "config", "local")]
    dbs.sort(key=lambda d: d["sizeOnDisk"], reverse=True)

    if not dbs:
        print("No user databases found.")
        return

    total_size = 0
    total_docs = 0

    print("=== MongoDB Status ===")
    print()
    print(f"  {'Database':<20} {'Collections':<14} {'Documents':<14} Size")
    print(f"  {'─' * 20} {'─' * 13} {'─' * 13} {'─' * 10}")

    for d in dbs:
        sdb = client[d["name"]]
        colls = [c for c in sdb.list_collection_names() if not c.startswith("system.")]
        docs = sum(sdb[c].estimated_document_count() for c in colls)
        total_size += d["sizeOnDisk"]
        total_docs += docs
        print(f"  {d['name']:<20} {len(colls):<14} {docs:<14,} {fmt_size(d['sizeOnDisk'])}")

    print(f"  {'─' * 20} {'─' * 13} {'─' * 13} {'─' * 10}")
    print(f"  {'Total':<20} {f'{len(dbs)} databases':<14} {total_docs:<14,} {fmt_size(total_size)}")


if __name__ == "__main__":
    main()

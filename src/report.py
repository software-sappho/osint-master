"""Output handling: print results to stdout and save them to a file."""

import os
import sys

# Results are written here when -o is a bare filename rather than a path.
OUTPUT_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "output")


def write_report(lines, filename):
    """Print each line to stdout and save the whole report to `filename`.

    `lines` is a list of strings - one line of the report per item.
    A bare filename goes into the output/ directory; a path with a
    directory in it is used as given.
    """
    for line in lines:
        print(line)

    if os.path.dirname(filename):
        path = filename              # user gave a path, respect it
    else:
        os.makedirs(OUTPUT_DIR, exist_ok=True)
        path = os.path.join(OUTPUT_DIR, filename)

    try:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    except OSError as error:
        # Don't lose the results just because the file couldn't be written.
        print(f"Error: could not write to {path}: {error}", file=sys.stderr)
        return None

    print(f"Data saved in {path}")
    return path
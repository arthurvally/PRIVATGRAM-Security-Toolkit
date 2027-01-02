"""Frozen desktop entry point and private worker mode."""
import sys


def main():
    if sys.argv[1:2] == ["--worker"]:
        from visual_toolkit.worker import main as worker
        return worker(sys.argv[2:])
    if sys.argv[1:2] == ["--self-check"] and len(sys.argv) == 3:
        from visual_toolkit.self_check import main as check
        return check(sys.argv[2])
    if len(sys.argv) != 1:
        return 2
    from visual_toolkit.app import main as app
    return app()


if __name__ == "__main__":
    raise SystemExit(main())

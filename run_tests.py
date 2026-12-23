import os
import subprocess
import sys

if len(sys.argv) < 2:
    print("Usage: python run_tests.py <version_dir>  (e.g., python run_tests.py v1)")
    sys.exit(1)

version_name = sys.argv[1]
root = os.path.dirname(os.path.abspath(__file__))
version_dir = os.path.join(root, version_name)
starter_dir = os.path.join(root, "starter_support")

if not os.path.isdir(version_dir):
    print(f"Error: folder '{version_name}' not found.")
    sys.exit(1)

env = os.environ.copy()
env["PYTHONPATH"] = os.pathsep.join([version_dir, starter_dir])

runner_code = (
    "import runpy, signal, sys, types\n"
    "if not hasattr(signal, 'SIGALRM'):\n"
    "    try:\n"
    "        import timeout_decorator\n"
    "    except ImportError:\n"
    "        timeout_decorator = types.ModuleType('timeout_decorator')\n"
    "        sys.modules['timeout_decorator'] = timeout_decorator\n"
    "    timeout_decorator.timeout = lambda *args, **kwargs: (lambda fn: fn)\n"
    "sys.argv = sys.argv[1:]\n"
    "runpy.run_path(sys.argv[0], run_name='__main__')\n"
)

tests = [
    ("test_messenger.py", "test_messenger_output.txt"),
    ("test_experiments.py", "test_experiments_output.txt"),
]

for test_file, output_file in tests:
    test_path = os.path.join(starter_dir, test_file)
    if not os.path.exists(test_path):
        continue

    print(f"\n=== Running {test_file} on {version_name} ===")
    result = subprocess.run(
        [sys.executable, "-c", runner_code, test_path],
        env=env,
        capture_output=True,
        text=True,
    )

    combined_output = result.stdout + result.stderr
    print(combined_output)

    out_path = os.path.join(version_dir, output_file)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(f"$ python run_tests.py {version_name}  # {test_file}\n\n")
        f.write(combined_output)

    print(f"Saved output to: {os.path.join(version_name, output_file)}")
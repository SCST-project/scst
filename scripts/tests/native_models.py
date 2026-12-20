# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the actual SCST models through the public OSA-K CLI in scratch projects."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]


class Fixture(unittest.TestCase):
    def analyze(self, tool, source, expected, *, rule=None):
        with tempfile.TemporaryDirectory(prefix="scst-model-") as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            source = source.rstrip("\n") + "\n"
            (root / "fixture.c").write_text(source)
            policy = json.loads((ROOT / "scripts/policy" / tool / "config.json").read_text())
            project = dict(version=1, name="model", analyzers=[tool], scopes={"sources": ["."]},
                           source_groups={"fixture": ["fixture.c"]})
            policy["required_coverage"] = ["fixture"]
            for entry in policy["models"] + policy.get("source_macros", []):
                path = Path(entry.get("path") or entry["file"])
                (root / path.parent).mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / path, root / path)
            if rule:
                path = root / "finding.cocci"
                path.write_text(rule)
                args = ["--rule", str(path)]
            else:
                project["targets"] = {"kernel": "kernel"}
                profile = next(p for p in policy["profiles"] if p["name"] == "kernel")
                profile["roots"] = ["."]
                profile["build"]["forced_include"]["when_exists"] = "fixture.c"
                policy.update(profiles=[profile], enabled=["warning", "portability"],
                              enable_unused_functions_in_full_project=False, omitted_system_headers=[])
                command = dict(directory=tmp, file="fixture.c",
                               arguments=["cc", "-D__KERNEL__", "-std=gnu11", "-c", "fixture.c"])
                (root / "commands.json").write_text(json.dumps([command]))
                args = ["--compile-commands", "commands.json"]
            config = root / "scripts/policy"
            (config / tool).mkdir(parents=True)
            (config / tool / "config.json").write_text(json.dumps(policy))
            (config / "project.json").write_text(json.dumps(project))
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            executable = shutil.which(os.environ["OSA_K"])
            self.assertIsNotNone(executable, f"Cannot find {os.environ['OSA_K']}")
            kit = Path(executable).resolve()
            result = subprocess.run(
                [kit, "run", tool, "--config-dir", "scripts/policy", "--require-coverage",
                 "--jobs", "1", "--run-dir", "result", *args, "fixture.c"],
                cwd=root, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                timeout=90)
            self.assertEqual((root / "fixture.c").read_text(), source)
            self.assertEqual(result.returncode, int(bool(expected)), result.stdout)
            data = json.loads(subprocess.check_output(
                [kit, "report", "findings", "--run", "result", "--analyzer", tool, "--format", "json"],
                cwd=root, timeout=30))
            return [row for row in data["findings"] if not row["suppressed"]]


class CppcheckModels(Fixture):
    def check(self, source, expected=None, *, expected_lines=None):
        rows = self.analyze("cppcheck", source, expected)
        if expected:
            self.assertTrue(any(row["rule"] == expected and row["file"] == "fixture.c"
                                and (not expected_lines or row["line"] in expected_lines)
                                for row in rows), rows)
        else:
            self.assertEqual(rows, [])

    def test_valid_allocations_are_not_reported(self):
        self.check("""
void fixture(void)
{
    int *p = kmalloc_obj(*p, 0);
    if (!p) return;
    *p = 17;
    kfree(p);
}
int *create(void) { return kzalloc_obj(int, 0); }
void array(void)
{
    int *p = kmalloc_objs(int, 4, 0);
    if (!p) return;
    p[3] = 17;
    kfree(p);
}
""")

    def test_allocations_still_report_leaks_and_use_after_free(self):
        cases = (
            ("void fixture(void) { kzalloc_obj(int, 0); }", "leakReturnValNotUsed"),
            ("int fixture(void) { int *p = kmalloc_obj(int, 0); "
             "if (!p) return 0; kfree(p); return *p; }", "deallocret"),
            ("void fixture(void) { int *p = kmalloc_obj(int, 0); "
             "if (!p) return; *p = 1; }", "memleak"),
        )
        for source, diagnostic in cases:
            with self.subTest(diagnostic=diagnostic):
                self.check(source, diagnostic)

    def test_container_access_and_list_loop_bodies_remain_visible(self):
        declarations = """
struct list_head { struct list_head *next, *prev; };
struct item { struct list_head link; int values[2]; };
"""
        cases = (
            "void fixture(struct list_head *member) { "
            "struct item *item = container_of(member, struct item, link); item->values[3] = 1; }",
            "void fixture(struct list_head *head) { struct item *item; "
            "list_for_each_entry(item, head, link) { item->values[3] = 1; } }",
            "void fixture(struct list_head *head) { struct item *item, *next; "
            "list_for_each_entry_safe(item, next, head, link) { item->values[3] = 1; } }",
        )
        for source in cases:
            with self.subTest(source=source):
                self.check(declarations + source, "arrayIndexOutOfBounds")
                self.check(declarations + source.replace("values[3]", "values[1]"))

    def test_cpu_and_scatterlist_loop_bodies_remain_visible(self):
        cases = ("""
int nr_cpu_ids;
void *cpu_possible_mask;
void fixture(void)
{
    int cpu;
    int values[2];
    for_each_possible_cpu(cpu) { values[3] = 1; }
}
""", """
struct scatterlist { int values[2]; };
void fixture(struct scatterlist *head)
{
    struct scatterlist *sg;
    int i;
    for_each_sg(head, sg, 1, i) { sg->values[3] = 1; }
}
""")
        for source in cases:
            with self.subTest(source=source):
                self.check(source, "arrayIndexOutOfBounds")
                self.check(source.replace("values[3]", "values[1]"))

    def test_init_fs_scope_body_and_early_return_remain_visible(self):
        for body in ("{ values[3] = 1; }", "return values[3];"):
            source = "int fixture(void) { int values[2] = { 0 }; " \
                     "scoped_with_init_fs() " + body + " return 0; }"
            with self.subTest(body=body):
                self.check(source, "arrayIndexOutOfBounds")
                self.check(source.replace("values[3]", "values[1]"))
        self.check("int fixture(void) { int value; "
                   "scoped_with_init_fs() { value = 1; } return value; }")

    def test_trace_assignment_body_remains_visible(self):
        source = """
struct payload { int value; };
DECLARE_EVENT_CLASS(sample,
    TP_PROTO(struct payload *payload), TP_ARGS(payload),
    TP_STRUCT__entry(__array(int, values, 2)),
    TP_fast_assign(__entry->values[3] = payload->value;),
    TP_printk("%d", payload->value)
);
DEFINE_EVENT(sample, sample_event,
    TP_PROTO(struct payload *payload), TP_ARGS(payload)
);
void fixture(struct payload *payload) { trace_sample_event(payload); }
"""
        # The only invalid access is in TP_fast_assign. Macro expansion may
        # locate it at the invocation or at the argument carrying the body.
        lines = source.splitlines()
        invocation = range(lines.index("DECLARE_EVENT_CLASS(sample,") + 1,
                           lines.index(");") + 2)
        self.check(source, "arrayIndexOutOfBounds", expected_lines=invocation)
        self.check(source.replace("values[3]", "values[1]"))


class CoccinelleModels(Fixture):
    def check(self, source, pattern="probe@p(...)", expected=1):
        rule = ("virtual report\n@r@\nposition p;\n@@\n" + pattern +
                "\n@script:python depends on report@\np << r.p;\n@@\n"
                'coccilib.report.print_report(p[0], "model finding")\n')
        rows = self.analyze("coccicheck", source, expected, rule=rule)
        self.assertEqual(len(rows), expected, rows)
        for row in rows:
            self.assertIn("model finding", row["message"])

    def test_kunit_annotations_retain_function_bodies(self):
        for annotation in ("SCST_KUNIT_VISIBLE", "SCST_KUNIT_VISIBLE_INLINE"):
            with self.subTest(annotation=annotation):
                self.check(annotation + "\nvoid fixture(void) { probe(); }\n")
                self.check(annotation + "\nvoid fixture(void) { other(); }\n", expected=0)

    def test_trace_exit_is_not_a_return_statement(self):
        self.check("void fixture(void) { TRACE_EXIT(); }\n", pattern="return@p;", expected=0)
        self.check("void fixture(void) { TRACE_EXIT(); return; }\n", pattern="return@p;")

    def test_cpu_iterator_retains_its_body(self):
        source = "void fixture(void) { int cpu; for_each_possible_cpu(cpu) { probe(); } }\n"
        self.check(source)
        self.check(source.replace("probe();", "other();"), expected=0)

    def test_init_fs_scope_retains_body_and_early_return(self):
        for body in ("{ probe(); }", "return probe();"):
            source = ("int fixture(int kthread) { if (kthread) { "
                      "scoped_with_init_fs() " + body + " } return fallback(); }\n")
            with self.subTest(body=body):
                self.check(source)
                self.check(source.replace("probe()", "other()"), expected=0)
                self.check(source, pattern="return@p fallback(...);")
                self.check(source, pattern="return@p probe(...);",
                           expected=int(body.startswith("return")))

    def test_current_sysfs_macro_retains_generated_function(self):
        source = 'ISCSI_SESS_BOOL_PARAM_ATTR(initial_r2t, "InitialR2T");\n'
        self.check(source, pattern="iscsi_get_bool_value@p(...)")
        self.check(source, pattern="unexpected_callback@p(...)", expected=0)

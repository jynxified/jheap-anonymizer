# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

`jheap-anonymizer` is a Java 17 command-line tool (picocli) that streams Java heap dumps (HPROF) record by record and
writes an anonymized copy that still opens in analyzers like Eclipse MAT. Object IDs, references, GC roots, array
lengths, field types, the class hierarchy and the file header must never change; anonymized values are overwritten
byte for byte with `X`, so every length stays identical. `README.md` is the user-facing spec (levels, options,
output format, exit codes) and is written in a casual, joking tone that changes must preserve.

## Commands

```bash
mvn clean package                      # compile, run all tests, build target/*-jar-with-dependencies.jar
mvn test                               # tests only
mvn test -Dtest=AnonymizerRecordProcessorTest -Djacoco.haltOnFailure=false                 # single test class
mvn test -Dtest='AnonymizerRecordProcessorTest$ConstructorTests*' -Djacoco.haltOnFailure=false   # single @Nested group
java -jar target/jheap-anonymizer-1.0.0-SNAPSHOT-jar-with-dependencies.jar [-a LEVEL] [-c] [-d DIR] [-b MB] [-v|-vv] FILE...
```

There is no Maven wrapper and no formatter, linter or static analysis plugin (Spotless, Checkstyle, SpotBugs, PMD,
OWASP Dependency-Check) configured in `pom.xml`; the build compiles, runs Surefire and creates a JaCoCo coverage
report (`target/site/jacoco/`, phase `test`). Also in phase `test`, `jacoco:check` fails the build if line or branch
coverage of the whole bundle drops below 80 %. Partial test runs (`-Dtest=...`) therefore need
`-Djacoco.haltOnFailure=false`, and `target/jacoco.exec` is appended to across runs, so only builds starting with
`clean` produce reliable numbers.

CI: `.github/workflows/build.yml` (GitHub Actions) runs `mvn clean package` on Java 17, 21 and 25 for pushes and
pull requests to `main`. On pushes to `main`, the `coverage-badge` job (the only one with `contents: write`) turns the
Java 17 `jacoco.csv` into `coverage.svg` and force-pushes it as a single commit to the orphan branch `badges`. Below
the title in `README.md`, the badges are ordered: build status, code coverage (served from that branch), license, AI
assistance. Actions are pinned to commit SHAs.

`LargeHeapDumpGenerator` (test sources) is not a JUnit test; it generates a ~4 GiB real heap dump for manual tests:
`mvn test-compile && java -cp target/test-classes hack.jynxified.jheap_anonymizer.app.LargeHeapDumpGenerator [targetFile] [sizeInMiB]`.

## Architecture

Packages under `hack.jynxified.jheap_anonymizer`:

- `app` – entry point and HPROF processing.
- `cli` – picocli mixins (`ParamsMixin` for options/positional files, `OutputMixin` for stdout/stderr), `Logger`
  (info/error/debug `-v`/trace `-vv`, `String.format` style), `ProgressBar` and `TerminalDetector`.
- `ioc` – a minimal hand-rolled DI: `ObjectFactory` creates all collaborators (streams, ZIP/AES output, processor,
  progress bar) so tests can mock it; `ObjectRegistrar` is a static `Class -> instance` registry.

Processing flow (`JHeapAnonymizerApplication.call()` → `processHeapDumps`):

1. Registers `OutputMixin`, `ParamsMixin`, `ObjectFactory` and `Logger` in `ObjectRegistrar`.
   `AnonymizerRecordProcessor` pulls `Logger` and the anonymization level from there in its constructor, so tests
   must clear the registry (via reflection on the `registry` field) and register mocks first.
2. For each input file: open `HprofInputStream`, create `HprofOutputStream` (plain file, or a zip4j entry; AES-256 if
   `JHEAP_ANONYMIZER_ZIP_PASSWORD` is set and non-empty). A failure on one file is logged, its incomplete output is
   deleted, and processing continues with the next file.
3. At `MAXIMUM` only, a pre-scan pass (`prescanDumpRecord`) classifies UTF-8 string IDs as class/method/field names,
   because the `HPROF_UTF8` string table precedes the records referencing it; then `inStream.clear()` rewinds the
   same stream for the main pass.
4. Main pass: `processAllRecords` feeds every record to `AnonymizerRecordProcessor.processDumpRecord`.

HPROF record model:

- `HprofInputStream.nextRecord()` returns only record *headers* (`HprofRecord`). Inside a `HPROF_HEAP_DUMP` /
  `HPROF_HEAP_DUMP_SEGMENT` it switches to sub-record mode and returns each GC root/class/instance/array dump as its
  own `HprofRecord` with body size 0 until `HPROF_HEAP_DUMP_END`. The handler is responsible for consuming exactly
  the record's body from the input stream; anything else desynchronizes all subsequent records.
- `RecordType` is implemented by `TopLevelRecordType` and `SubLevelRecordType`; unknown tags fail fast.
- `processDumpRecord` writes the header via `outStream.writeRecord(record)`, then dispatches on the type and copies
  or overwrites the body field by field. Instance dumps are decoded with `ClassMetaInfo` (field types collected from
  earlier class dumps) and `DataType` (type sizes; identifier size comes from the file header).
- Levels are cumulative (`AnonymizationLevel.isAtLeast`): `STANDARD` primitive instance fields and primitive arrays;
  `EXTENDED` adds static fields and constant pools; `MAXIMUM` adds names in the UTF-8 table, replaced by a hex
  HMAC-SHA256 with a per-file random key and a `class_`/`method_`/`variable_` prefix. JDK package classes
  (`JDK_PACKAGES`, taken from the running JVM's modules) and primitive array class names (`[I`) stay unchanged, and
  object array names keep their `[L...;` structure. The package-private constructor accepting a fixed key exists for
  reproducible tests.

Tests use JUnit 5 (`@Nested` groups), AssertJ and Mockito. `HprofTestDumpBuilder` builds synthetic HPROF byte
streams for processor and stream tests.

## Conventions observed in the code

- Every class, method and constant has JavaDoc; `final` on parameters and locals.
- Exit codes: `0` run finished (even if single files failed), `1` run failed as a whole, `2` invalid options
  (picocli). Errors go to stderr, everything else to stdout.
- When adding or changing an option or behavior, update `showHelp()` in `JHeapAnonymizerApplication` and `README.md`
  together.

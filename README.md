```
   _  _                                                                               _
  (_)| |__    ___   __ _  _ __           __ _  _ __    ___   _ __   _   _  _ __ ___  (_) ____  ___  _ __
  | || '_ \  / _ \ / _` || '_ \  _____  / _` || '_ \  / _ \ | '_ \ | | | || '_ ` _ \ | ||_  / / _ \| '__|
  | || | | ||  __/| (_| || |_) ||_____|| (_| || | | || (_) || | | || |_| || | | | | || | / / |  __/| |
 _/ ||_| |_| \___| \__,_|| .__/         \__,_||_| |_| \___/ |_| |_| \__, ||_| |_| |_||_|/___| \___||_|
|__/                     |_|                                        |___/

                                    ::: Version 1.0.0 | @Jynx :::

        _ Mail ____________  _ GitHub ____________________   _ BLOG ________________________
        jynxified@proton.me | https://github.com/jynxified | https://jynxified.wordpress.com

```

# ## jheap-anonymizer

[![Build](https://github.com/jynxified/jheap-anonymizer/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/jynxified/jheap-anonymizer/actions/workflows/build.yml)
[![Code coverage](https://raw.githubusercontent.com/jynxified/jheap-anonymizer/badges/coverage.svg)](https://github.com/jynxified/jheap-anonymizer/actions/workflows/build.yml)
[![License: CC BY-NC-ND 4.0](https://img.shields.io/badge/License-CC%20BY--NC--ND%204.0-lightgrey.svg)](./LICENSE)
[![Built with AI assistance](https://img.shields.io/badge/Built%20with-AI%20assistance-D97757?logo=claude&logoColor=white)](#-did-anyone-say-jehova)

**jheap-anonymizer** is a command-line tool that anonymizes Java heap dumps (HPROF files).

Picture this: your application just ran out of memory in production. Again. Somebody has to analyze the heap dump, and that somebody is sitting in another team, another company, or another time zone. Unfortunately, a heap dump is basically a snapshot of everything your JVM had on its mind at that moment: passwords, session tokens, customer names, credit card numbers, that embarrassing log message you forgot to remove... You get the idea. Sending that file around is roughly as smart as mailing your house keys along with a note saying where you live.

This is where **jheap-anonymizer** steps in. It reads a heap dump, overwrites all the juicy live data, and writes a new heap dump that you can hand over without losing your job. The best part: the anonymized dump still works perfectly in heap dump analyzers like the Eclipse Memory Analyzer (MAT). Object references, object sizes, the dominator tree, shallow and retained heap: all of it stays exactly the same. Only the secrets are gone. Poof!

Here's how it looks like:

![](./assets/jha_screenshot.jpg "The Java Heap Dump Anonymizer")

## ## Features

- **Three flavors of paranoia:** Choose between the anonymization levels `STANDARD`, `EXTENDED` and `MAXIMUM`, depending on how much you trust the person on the other end.
- **Analysis-proof:** Object references are never touched, so MAT and friends report the same memory consumers, the same object graph and the same retained sizes as for the original dump.
- **Size doesn't matter:** Heap dumps are processed as a stream, record by record, so a 50 GB dump does not need 50 GB of RAM. The read and write buffer size is adjustable, too.
- **Zip it, lock it:** Anonymized dumps can be written directly into ZIP files, optionally encrypted with AES-256. No extra step, no unencrypted copy lying around.
- **Bulk discount:** Pass as many heap dumps as you like in one go. Each one is processed separately.
- **Are we there yet?** A progress bar with throughput and ETA keeps you company while you wait. It even behaves itself when the output is redirected to a file or pipe.
- **No half-baked leftovers:** If processing a heap dump fails, the incomplete destination file is deleted automatically.
- **Keeps calm and carries on:** A missing or broken input file is reported, and the remaining files are processed anyway.

## ## How it works (a.k.a. what exactly gets nuked)

I know, I know: you just want to run the thing. But since you are about to trust it with your production data, you should know what it does. (And if you don't care, skip to [Usage](#-usage). I won't tell anyone.)

A heap dump consists of records. The tool reads every single one of them and either copies it unchanged or anonymizes it before writing it to the destination file. Anonymized values are overwritten with the character `X`, byte for byte. The length of every value stays exactly the same, which is precisely why analyzers don't notice anything.

What gets anonymized depends on the anonymization level. Each level includes everything of the levels above it:

| Level      | What gets anonymized                                                                                                                                                                                              |
|------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `STANDARD` | **Live data:** the values of all primitive instance fields (`int`, `long`, `boolean`, `char`, ...) and the contents of all primitive arrays. Since strings are backed by `byte[]` or `char[]` arrays, this includes the contents of all strings. In short: all live data. |
| `EXTENDED` | Additionally, the primitive values in the constant pools and static fields of all classes.                                                                                                                       |
| `MAXIMUM`  | Additionally, all **names**: class, method, field and source file names, plus every other entry of the dump's string table.                                                                                     |

**What is never touched (on purpose):** object IDs and object references (including object arrays), GC roots, array lengths, field types, the class hierarchy, and the file header. These hold no actual data of yours, but analyzers need every single one of them. On `STANDARD` and `EXTENDED`, all names stay readable as well, so `com/acme/secret/PasswordVault` remains `com/acme/secret/PasswordVault`. If that name alone is already too revealing, `MAXIMUM` is your friend.

**How names are anonymized on `MAXIMUM`:** Each name is replaced by its HMAC-SHA256, hex-encoded. If the name is used as a class name, method name or field name elsewhere in the dump, the hash gets the prefix `class_`, `method_` or `variable_`, so you can still tell what you are looking at. Names whose role can't be determined get no prefix at all. Finding out which name plays which role requires an additional pre-scan, so on `MAXIMUM` every heap dump is read twice. Grab a coffee.

There are two exceptions, because MAT simply refuses to cooperate without them:

* Classes from JDK packages (e.g. `java/lang/String`) keep their names. They don't reveal anything about your application anyway.
* Array class names keep their structure. Primitive arrays like `[I` stay as they are, and in object arrays like `[[Lcom/acme/Foo;` only the element class name is anonymized (`[[Lclass_<hash>;`).

**About that HMAC key:** For every heap dump file, a new 32-byte key is generated with a cryptographically strong random number generator. It is never written or logged anywhere. So nobody can recover the original names by hashing a list of guessed names and comparing the results (dictionary attack). Within one dump, identical names always produce identical hashes. The flip side: the same name in two different dumps produces two different hashes, so you can't compare names *across* anonymized dumps. That's not a bug, that's the price of security. Sorry.

**Pro tip for the meticulous:** The list of JDK packages comes from the Java runtime that runs **jheap-anonymizer**, not from the JVM that created the dump. So run the tool on the same or a newer Java version than the application whose dump you are anonymizing. Otherwise, JDK classes that your runtime doesn't know get hashed like your own classes, which may confuse your analyzer.

## ## Prerequisites

* **To run it:** a Java runtime, version 17 or newer.
* **To build it:** a JDK, version 17 or newer, plus [Apache Maven](https://maven.apache.org/).
* **Something to anonymize:** a heap dump in HPROF format, obviously.

In case you don't have a heap dump at hand (lucky you!), here are some ways to get one from a running JVM:

```bash
jcmd <pid> GC.heap_dump /path/to/dump.hprof
jmap -dump:live,format=b,file=/path/to/dump.hprof <pid>
```

Or let the JVM create one all by itself the moment things go south:

```bash
java -XX:+HeapDumpOnOutOfMemoryError -XX:HeapDumpPath=/path/to/dumps -jar your-app.jar
```

## ## Building

There is no installer, and there is no fancy download page. You build it yourself, like in the good old days. Don't worry, it's a one-liner. Well, three, if you count the clone.

```bash
git clone https://github.com/jynxified/jheap-anonymizer.git
cd jheap-anonymizer
mvn clean package
```

Maven compiles everything, runs all the tests and creates two JAR files in `target/`. The one you want is the self-contained one, which bundles all dependencies:

```
target/jheap-anonymizer-1.0.0-SNAPSHOT-jar-with-dependencies.jar
```

Copy it wherever you like. `~/.local/bin/` is a fine place, for example.

In case you only want to run the tests (because you don't trust me, which is fair):

```bash
mvn test
```

And in case you don't even trust your own machine: GitHub builds and tests every push on Java 17, 21 and 25. The badge at the very top tells you whether the latest build is green. If it's red, I'm probably already on it. Probably.

Right next to it sits the code coverage badge. It shows how much of the code the tests actually run through, measured with [JaCoCo](https://www.jacoco.org/jacoco/) and refreshed with every push to `main`. In case you want to see the details yourself, every local build leaves a full HTML report in `target/site/jacoco/index.html`. Spoiler: it's a lot of green. And it has to stay that way: if line or branch coverage ever drops below 80 %, the build fails. No tests, no JAR. Harsh, but fair.

## ## Usage

```bash
java -jar jheap-anonymizer-1.0.0-SNAPSHOT-jar-with-dependencies.jar [OPTIONS] PATH|PATTERN [PATH|PATTERN ...]
```

Pass one or more heap dump files. Patterns like `/var/dumps/*.hprof` work too, but full disclosure: that's your shell doing the work, not me. All options are optional, so the simplest possible call looks like this:

```bash
java -jar jheap-anonymizer-1.0.0-SNAPSHOT-jar-with-dependencies.jar dump.hprof
```

Each anonymized heap dump gets a name that tells you exactly what happened to it:

```
anonymized_<yyyyMMdd-HHmmss>_<LEVEL>_<original file name>
```

For example, `dump.hprof` anonymized on `STANDARD` becomes `anonymized_20261204-165409_STANDARD_dump.hprof`. All files of one run share the same timestamp. With compression enabled, `.zip` is appended to the name.

**Pro tip (to save even more time)**

Typing `java -jar` plus that monster of a file name gets old fast. Create an alias in your `.bashrc`, `.zshrc` or whatever your shell of choice calls it:

```bash
alias jheap-anonymizer="java -jar ~/.local/bin/jheap-anonymizer-1.0.0-SNAPSHOT-jar-with-dependencies.jar"
```

All examples below use this alias, because I'm lazy too.

### Options

**|Choosing the anonymization level|**

```
-a | --anonymization=LEVEL
```

Sets the anonymization level: `STANDARD`, `EXTENDED` or `MAXIMUM`. Without this option, `STANDARD` is used. See [How it works](#-how-it-works-aka-what-exactly-gets-nuked) for the gory details of each level.

```bash
jheap-anonymizer -a MAXIMUM dump.hprof
```

**|Setting the buffer size|**

```
-b | --buffer-size=SIZE
```

Sets the size of the read buffer and the write buffer in megabytes (1 MB = 1024 × 1024 bytes). Valid values are whole numbers from 1 to 2047. Without this option, 10 MB is used.

Why 2047, you ask? Because a buffer is a Java byte array, and Java arrays can't hold more than `Integer.MAX_VALUE` bytes. 2047 MB is the largest whole number of megabytes that fits. Blame Java, not me. Also keep in mind that there are two buffers, so the JVM needs at least twice this amount of heap. A bigger buffer may speed things up on slow disks, but don't expect miracles.

```bash
jheap-anonymizer -b 64 dump.hprof
```

**|Compressing (and encrypting) the output|**

```
-c | --compress
```

Writes each anonymized heap dump directly into its own ZIP file (Deflate compression) instead of a plain HPROF file. Heap dumps compress really well, and an anonymized one compresses even better, since it is full of `X`s.

If the environment variable `JHEAP_ANONYMIZER_ZIP_PASSWORD` is set and not empty, the ZIP file is encrypted with AES-256, using its value as password. If it isn't set, or is empty, the ZIP file is not encrypted. The output tells you which of the two happened, so there are no surprises. The password is never shown anywhere.

```bash
jheap-anonymizer -c dump.hprof
```

**Pro tip for the security-minded:** Don't type the password directly into your command line, or it ends up in your shell history for all eternity. Let `read` ask for it instead:

```bash
read -rs JHEAP_ANONYMIZER_ZIP_PASSWORD && export JHEAP_ANONYMIZER_ZIP_PASSWORD
jheap-anonymizer -c dump.hprof
unset JHEAP_ANONYMIZER_ZIP_PASSWORD
```

By the way: AES-encrypted ZIP files can't be opened by every unzip tool out there. 7-Zip, for example, handles them just fine.

**|Choosing the destination directory|**

```
-d | --destination=PATH
```

Sets the directory where the anonymized heap dumps are stored. If the directory doesn't exist yet, it is created, including all missing parent directories. If the path points to an existing file instead of a directory, the tool refuses to work, and rightly so.

Without this option, a new directory with a random name is created in your system's temporary directory (e.g. `/tmp` on Linux). The output tells you where exactly, so you don't have to go looking for it.

```bash
jheap-anonymizer -d ./anonymized dump.hprof
```

**|Talking a lot|**

```
-v  | --verbose
-vv | --ultraverbose
```

`-v` is the debug mode: it shows what happens to every class, instance and array, including how many bytes were anonymized. `-vv` is the trace mode: it additionally shows every single record, including its type, tag, size and file position. On a heap dump of a few gigabytes, that is *a lot* of text. You have been warned.

In both modes, the progress bar is turned off, since the log lines would otherwise get tangled up with it.

**|Getting help|**

```
-h | --help
```

Shows a short help text with all options. Think of it as a tiny version of this README, minus the jokes.

### Putting it all together

```bash
jheap-anonymizer -a EXTENDED -c -d ./anonymized /var/dumps/*.hprof
```

This anonymizes all `.hprof` files in `/var/dumps` on level `EXTENDED`, puts each of them into a ZIP file (encrypted, if the password variable is set), and stores the results in `./anonymized`. Done.

### Exit codes

* **0:** The run has finished. Careful: this includes runs in which individual files have failed. Those are listed in the output and counted in the summary at the end.
* **1:** The run failed as a whole, e.g. because the destination directory couldn't be created.
* **2:** Invalid command-line options, e.g. an unknown anonymization level or a buffer size of 4096.

## ## Did anyone say Jehova?

Some everyday topics get people so riled up you’d think they were all collectively sitting on the toilet after a monster dump, realizing they’re completely out of toilet paper.

AI is one of those topics! Or more specifically: AI-assisted software development. Or any of the countless other buzzwords that have popped up around it. Take your pick.

Yeah, fair enough—back in the good old days, software was written by hand. By gruff, muscular, towering men wearing breastplates and helmets, wielding monochrome text-only editors. Or rather: by pale, pimply teenagers and tech-obsessed uncles with wild gray hair. Either way, software development was an art form in its own right. It was pure craftsmanship—from the very first line to the very last.

I belong to that generation, too. I love writing code by hand, and I’ve probably typed, read, and tested several thousand miles of it by now! In fact, **jheap-anonymizer** itself is 98% completely handcrafted.

On the flip side, that doesn’t mean I reject new technologies or run away from them in a panic. When it comes to AI in particular, the IT world is deeply divided. Should you even use it? Isn’t it "uncool" and an absolute no-go for "real" developers? Isn’t that "cheating"? And besides, aren’t we developers just automating ourselves out of a job?

Fact is: AI is a tool! A ridiculously powerful one, sure (maybe more powerful than anything ever invented before), but at the end of the day, still "just" a tool. And a remarkably practical one at that. That’s why, at some point, I brought AI into the development of **jheap-anonymizer**. I had it analyze the code for bugs and generate test classes, I implemented new features with agent assistance, and I used it to write, review, and expand the documentation. All of that saved me hours of repetitive grunt work—and therefore actual lifetime.

Did it make the product any worse? No, quite the opposite! The AI agent caught bugs I had completely missed and failed to find despite months of intensive manual testing. It flagged two significant security vulnerabilities that I was able to patch right away. It wrote more thorough and comprehensive test code than I ever would have myself (and kept it up to date with every single change). And on its own initiative, it suggested adjustments that were genuinely great ideas and enriched the product.

That’s why I have zero problem pointing this out openly. Of course, you’re completely free to turn up your nose and walk away from **jheap-anonymizer**. Or you can simply take it for what it is: a useful piece of software that (hopefully) makes your life a little easier. The choice is yours.

## ## Disclaimer

**jheap-anonymizer** is provided "as is" without any warranty of any kind, either expressed or implied. Use it entirely at your own risk. The author (that's me) shall not be liable for any damages, data loss, leaked secrets, system failures, or serious trouble you, your colleagues, your compliance officer or their beloved pets might get into caused by the use or misuse of it.

And seriously: anonymization reduces risk, it doesn't make it disappear. Choose the level that fits your data, and take a quick look into the anonymized dump before you send it off. On `STANDARD` and `EXTENDED`, for example, all class, method and field names are still readable, and some names reveal more than you'd think.

So if you screw things up and your deepest secrets land in the hands of your in-laws or your company's fierce, scowling rival, spank yourself, not me! I’m just an overenthusiastic developer with far too much spare time (and plenty of boredom).

## ## License

This project is licensed under **[CC BY-NC-ND 4.0](https://creativecommons.org/licenses/by-nc-nd/4.0/)** (Attribution-NonCommercial-NoDerivatives).

In terms normal humans can understand, this means:

* **Non-Commercial Use:** You are free to use, share, and enjoy it for personal or educational purposes.
* **Commercial Use:** Strict no-go without my explicit written permission.
* **No Modifications:** You cannot change, tweak, or remix this tool (or parts of it) and redistribute it without my explicit written permission.

When in doubt, just hit me up. Most people say I'm a nice guy. (The others were never heard from again.)

## ## Contact

Questions, bugs, compliments, or a heap dump that made the tool cry? Here's how to reach me:

[jynxified@proton.me](mailto:jynxified@proton.me)

Also, check out my BLOG for news about Cybersecurity, Security Vulnerabilities, and whatever buzzword-stuffed IT trend it takes to fill the gaps:

[https://jynxified.wordpress.com/](https://jynxified.wordpress.com/)

## ## History

* **1.0.0 (2026-12-04):** Initial version.

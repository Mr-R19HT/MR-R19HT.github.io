---
date: 2026-12-18 19:20:45
layout: post
title: Bypassing iOS Commercial RASP

description: 
image: /assets/img/ios-pentesting/bypass-ios-commercial-rasp/phinks3.jpeg
optimized_image: /assets/img/ios-pentesting/bypass-ios-commercial-rasp/phinks3.jpeg
category: blog
tags:
  - iOS Pentesting
  - IOS Penetration Testing
  - RASP
  - Dynamic Analysis
  - Mobile Pentesting
  - Application Security
  - Jailbreak Detection
  - SSL Pinning
---

**_Disclaimer:_** _This write-up is for educational purposes and authorized security research only. should only be used against applications you own or are explicitly authorized to test._

## Agenda:
1. [Introduction](#introduction)
2. [RASP Strength](#rasp-strength)
3. [RASP Architecture](#rasp-architecture)
4. [Attack Surface & Runtime Analysis](#attack-surface--runtime-analysis)
5. [Bypass Methodology](#bypass-methodology)
6. [Conclusion](#conclusion)

## Introduction
This article follows my investigation of a commercial iOS RASP solution. I’ll look at how its protections work, how it detects a compromised environment, and how I eventually developed a way to bypass them.

But getting past the protection is only part of the story. The real goal was to understand what happened behind the scenes, trace the mechanisms involved, and assess their effectiveness from a mobile application security perspective.

## RASP Strength
Before getting into the technical details, credit where it's due.

In my opinion, the RASP solution examined in this research is among the strongest and most sophisticated commercial solutions currently available. It is used across a wide range of mobile applications, particularly in the banking and fintech sectors. Its protection mechanisms put up a serious challenge and made this one of the most demanding and rewarding bypass exercises I’ve worked on.

The solution is also evolving continuously, with further developments expected to push its protection capabilities even further.

This was not just another bypass attempt. It was a challenge that forced me to look deeper, question my assumptions, and understand modern RASP mechanisms from the inside.

## RASP Architecture
The RASP solution examined in this research uses a **post-build integration** approach. Instead of requiring changes to the application's source code, the solution processes an already-compiled application and adds a runtime protection layer.

This differs from a traditional SDK-based approach, where developers integrate security components into the project during development and build time. Here, the protection is added directly to the compiled application.

At a high level, the process involves analyzing the application binary, integrating the required protection components, and producing a new, protected build.

Once the protected application is running, the integrated layer monitors runtime behavior and looks for potentially malicious activity or signs of a compromised environment.

The main advantage is integration flexibility: application owners can add runtime protection without changing the original source code or development workflow.

The following image illustrate the integration approach:
![image](/assets/img/ios-pentesting/bypass-ios-commercial-rasp/1.webp)

## Attack Surface & Runtime Analysis
Before trying to bypass the protection, I first needed to understand how it worked.

I started by examining the protected application, locating its security-related components, and observing how they behaved at runtime. The aim was to work from evidence rather than guess based on what appeared on the screen.

This gave me a clearer view of the application's attack surface, how the different protection mechanisms interacted, and where deeper investigation might lead.

### 4.1 Initial Application Inspection
I started with two IPA packages of the same application: one with RASP enabled (**SEC ON**) and one with protection disabled (**SEC OFF**).

The first question was simple: what actually changes when the protection is turned on?

To answer it, I used `diff` to compare the contents of both packages, including their directory structures and bundled files.
  ```
  diff -rq sec-on/Payload sec-off/Payload
  ```
The comparison revealed one notable difference: the SEC ON package contained an additional RASP framework in its `Frameworks` directory. That framework was absent from the SEC OFF package.
![image](/assets/img/ios-pentesting/bypass-ios-commercial-rasp/2.webp)

This gave me the first concrete lead: the protection had been integrated as an additional framework. It also provided a clear starting point for the next stage of analysis.

### 4.2 Static Analysis
With the framework identified, I moved on to its internal structure and its relationship with the host application.

I wanted to answer three questions: how does the framework initialize, how does it interact with the app, and where does it monitor runtime behavior?

I used **Ghidra** to inspect both the RASP framework and the application binary, looking for relevant functions, execution paths, and points of interaction.

The first obstacle appeared quickly: much of the decompiled output was heavily obfuscated. Function names and control flow offered few clues, making it difficult to understand the protection logic through decompilation alone.
![image](/assets/img/ios-pentesting/bypass-ios-commercial-rasp/3.webp)

#### 4.2.1 Strings and Imported Symbols Inspection
Since decompilation provided limited insight, I switched to another source of clues: strings and imported symbols.

I used `strings` to inspect the framework's imported APIs, filtering for functions related to process termination, debugging, dynamic loading, and runtime symbol resolution.
  
  ```bash
  strings RASP | grep -Ei 'exit|abort|kill|ptrace|sysctl|dlopen|dlsym|dyld'
  ```

The output contained several security-relevant imports: `_abort`, `_exit`, `_kill`, `_sysctl`, `_sysctlbyname`, `_dlsym`, and dyld APIs such as `__dyld_get_image_name`, `__dyld_image_count`, and `__dyld_register_func_for_add_image`.

These imports pointed toward areas worth investigating, including process termination, system-state inspection, runtime symbol resolution, and enumeration of loaded images. They were useful leads, but not yet proof that each API was part of an active detection routine.

![image](/assets/img/ios-pentesting/bypass-ios-commercial-rasp/4.webp)

Next, I searched for strings that might reveal common jailbreak or instrumentation indicators:

  ```bash
  strings -a RASP | grep -Ei 'terminat|kill|exit|tamper|integrity|jailbreak|debugger|frida|block|denied|security'
  
  strings -a RASP | grep -Ei 'jail|cydia|substrate|sileo|checkra1n|unc0ver|palera1n|/var/jb|/private/preboot|/bin/bash|ssh|frida|debug|ptrace|simulator|emulator' | sort -u
  ```

The searches did not reveal obvious plaintext jailbreak paths or recognizable Frida indicators. Most of the results were unrelated Swift runtime and Foundation symbols.
![image](/assets/img/ios-pentesting/bypass-ios-commercial-rasp/5.webp)

That left me with an incomplete picture. The imported APIs hinted at possible security capabilities, but the strings did not expose the exact checks or show when those APIs were used.
I treated the results as leads, not conclusions. Runtime observation would be needed to establish what the framework actually did.

#### 4.2.2 Static Analysis Limitations
Static analysis had given me useful leads, but it had not revealed the framework's detection logic.

Obfuscation made individual functions difficult to follow. Imported symbols and extracted strings suggested possible capabilities, but they did not show how or when those APIs were called.

I now knew which framework was responsible for the protection and had a list of APIs worth watching. What I still lacked was the execution flow connecting them.

That made runtime tracing the next necessary step.

### 4.3 Tracing
#### 4.3.1 Overcoming Initial Instrumentation Challenges
Runtime analysis introduced a new obstacle: the application consistently terminated shortly after Frida was introduced. That left little time to establish a stable session or inspect the framework.

To continue, I used a **RootHide** tweak to make Frida usable in the jailbroken environment. This allowed me to resume instrumentation and inspect the application while it was running.

With that obstacle addressed, I began by mapping the Objective-C surface exposed by the RASP framework its classes and methods.

#### 4.3.2 Enumerating the RASP Framework's Objective-C Surface
I used `frida-trace` to enumerate Objective-C methods belonging to classes within the `RASP` framework.

```bash
frida-trace -H ip:port -f app.com -m "*[RASP* *]"
```

The initial output revealed several classes with heavily randomized names and method selectors. One class that stood out was:
`RASP.HSUOY.....`
The class exposed 11 methods with obfuscated selectors. Another class, `RASP.H00db....`, appeared to be associated with the application's blocking, based on its `UIViewController` methods and the observed application behavior.
![image](/assets/img/ios-pentesting/bypass-ios-commercial-rasp/6.webp)

The randomized class and method names made it difficult to infer their purpose from their names alone. However, enumerating these methods provided an initial map of the framework's Objective-C interface and gave me specific targets for further runtime investigation.

I then narrowed the tracing scope to the suspected detection class and the class associated with the blocking behavior:

```bash
frida-trace -H ip:port -f app.com -m "*[RASP.HSUOY.... *]" -m "*[RASP.H00db.... *]"
```
Frida generated and loaded handlers for the selected methods, but that did not mean the methods had actually run. It only confirmed that the handlers were registered.

I launched the app and reproduced the blocking behavior. The process terminated, but the expected Objective-C method-call traces never appeared.
![image](/assets/img/ios-pentesting/bypass-ios-commercial-rasp/7.webp)

This suggested that the termination path was not visible through those methods alone. I expanded the investigation to native process-termination functions and lower-level runtime APIs.

#### 4.3.3 Tracing Native Process Termination
To find out how the process was terminating, I wrote a Frida tracing script to monitor functions such as `exit`, `_exit`, `abort`, `kill`, and related routines.

The script also attempted to capture a stack trace whenever one of these functions was called. This let me investigate termination independently of the Objective-C methods I had monitored earlier.

During execution, the tracing output revealed a call to:

```c
exit(-1);
```

The call occurred roughly two seconds after launch.

![image](/assets/img/ios-pentesting/bypass-ios-commercial-rasp/8.webp)

This gave me a concrete termination event to investigate: the process was invoking the native `exit` function with a status of `-1`, rather than simply disappearing without an identifiable request.

There was one limitation. The captured stack trace was empty, so I could not identify the immediate caller from this trace alone.

I also monitored dyld-related functions, including `_dyld_image_count` and `_dyld_get_image_name`. Their activity showed that the framework was querying information about images loaded into the process.

The relationship between these calls and the termination event was still unclear. I kept them as separate observations and continued tracing the native call paths.

#### 4.3.4 Identifying Jailbreak-Related File Checks
Next, I wanted to know whether the framework was checking the filesystem for jailbreak artifacts.

I wrote another Frida script to monitor file-related APIs such as `access`, `stat`, `open`, and their variants. It filtered calls for paths commonly associated with jailbreak environments and captured stack traces for matching operations.

This revealed several filesystem checks originating from the RASP framework, including:

- `/var/jb`
- `/private/preboot/jb`
- `/var/apt`
- `/var/dpkg`
- `/var/log/apt`
- `/var/lib/dpkg`
- `/var/mobile/Library/Sileo`

The captured call stacks also exposed offsets in the RASP binary associated with these operations.

![image](/assets/img/ios-pentesting/bypass-ios-commercial-rasp/9.webp)

I found another important detail: not every jailbreak-related check came from the RASP framework. The application's own binary, `App.iOS`, also performed filesystem checks, including one involving `/private/jailbreak.txt`.

![image](/assets/img/ios-pentesting/bypass-ios-commercial-rasp/10.webp)

So there were at least two sources of detection to distinguish: checks implemented by the application itself and checks performed by the RASP framework. From this point on, I tracked their origins separately.

#### 4.3.5 Mapping the Detection Call Flow
I then correlated the filesystem API traces with their backtraces to map the execution paths behind the observed checks.

Several RASP offsets appeared repeatedly:

| Observed offset | Initial observation                                                  |
| --------------- | -------------------------------------------------------------------- |
| `RASP+0x6f2c0`  | Associated with checks involving `/var/jb` and `/private/preboot/jb` |
| `RASP+0x6cb5c`  | Associated with checks involving package-management paths            |
| `RASP+0x84560`  | Appeared in the observed detection-related call flow                 |
| `RASP+0x7f148`  | Appeared as a recurring caller in the captured traces                |
| `RASP+0xb05c`   | Appeared in the broader execution path                               |
| `RASP+0x4e3f4`  | Associated with the observed application redirection path            |

![image](/assets/img/ios-pentesting/bypass-ios-commercial-rasp/11.webp)

These offsets gave me a starting map of the native paths involved in the observed detection activity.

I had not yet established the exact responsibility of every function. For that reason, I treated the offsets as locations observed in the call flow not as definitive function identifications. Further binary analysis and tracing would be needed to validate their roles.

The main open question was how these checks connected to the blocking behavior and the later process termination.

#### 4.3.6 Investigating Early Framework Initialization
The runtime traces had revealed several detection-related paths, but one question remained: why did the app terminate before many of my hooks could observe useful activity?

That raised the possibility that some protection logic was initialized very early before the application's normal execution flow.

To investigate, I returned to the framework's Mach-O structure and examined its `__mod_init_func` section. This section stores pointers to initialization routines, commonly called constructors. The dynamic loader executes these routines as the image is initialized, before the application's main execution flow begins.

The Mach-O inspection revealed the following section in the framework:

```text
Segment: __DATA_CONST
Section: __mod_init_func
Address: 0x00000000008ec348
Size:    0x0000000000000058
```

Since the target binary was ARM64, each function pointer occupied 8 bytes. Therefore, the section contained 11 initializer entries.

This finding offered another possible explanation for why the application terminated before my Objective-C tracing handlers produced useful results.

Instead of focusing only on APIs called later at runtime, I began investigating whether these initialization routines started the protection logic or registered the checks I had observed.

The section metadata identified the table and its size, but it did not reveal which initializer was responsible for the behavior. That still required runtime investigation.

#### 4.3.7 Dynamic Discovery of Initialization Entries
The first inspection gave me the table's location and size for that particular build. But hardcoding that address would make the approach fragile: another build could have a different layout or section size.

I wanted the script to find the section on its own. So I built a Frida script that inspected the framework's Mach-O load commands at runtime.

It read the loaded image's Mach-O header, identified the relevant segments, and searched their section tables for `__mod_init_func`. Once found, it extracted the section's virtual address and size, which could then be used to calculate the number of initializer entries.

That work exposed an important address-resolution issue.

In a later framework build, the script identified the following section:

![image](/assets/img/ios-pentesting/bypass-ios-commercial-rasp/12.webp)

The section size was `0x18`, which meant it contained three 64-bit initializer entries. Yet attempts to access those entries failed.

After reviewing the Mach-O parsing and address calculation, I found the issue: the script was treating the section's virtual address as though it were already an absolute process address. It was not. The runtime address had to account for the module's load base and the virtual address of its `__TEXT` segment.

The corrected calculation was:

```text
runtime_address = module.base + section_vmaddr - text_vmaddr;
```

In Frida, this was implemented as:

```javascript
var initAddr = mod.base.add(initVmaddr - textVmaddr);
```

This distinction was important because a virtual address taken from the Mach-O metadata is not, by itself, a valid absolute process address. The correct runtime location must account for the image's loading base and address layout.

After correcting the address calculation, the initializer table could be located and its entries processed. The subsequent output showed:

![image](/assets/img/ios-pentesting/bypass-ios-commercial-rasp/13.webp)

This confirmed that the updated script identified three entries and reported each slot as successfully replaced with the stub.

This investigation also highlighted why dynamically locating Mach-O sections is more reliable than assuming that a particular framework build will always use the same fixed offset or number of initializer entries.

#### 4.3.8 Expanding Runtime Tracing Beyond the Initial Checks
Finding the initialization table was not the end of the investigation. I continued expanding the instrumentation to capture other detection paths and check whether the framework used alternative APIs.

One detail stood out: filesystem checks continued to appear through `access()`. Monitoring only the APIs I had focused on earlier was clearly not enough to capture every relevant operation.

I combined the tracing logic into a broader diagnostic script covering several types of runtime activity:

- Filesystem operations such as `access`, `stat`, `lstat`, `open`, and related functions.
- Process-related operations, including `fork`, `exit`, `kill`, and `raise`.
- URL-related Objective-C methods, including `UIApplication` URL-handling methods.
- Objective-C filesystem operations through `NSFileManager`.
- Exception and crash information, including the exception type, program counter, link register, and available stack trace.

![image](/assets/img/ios-pentesting/bypass-ios-commercial-rasp/14.webp)

For matching filesystem checks, the script also recorded backtraces. This allowed me to connect each operation to its originating module and distinguish RASP activity from checks performed by the application itself.

I also added a Frida exception handler for crash investigation. It captured the available execution context and generated a backtrace when an exception occurred, providing visibility into failures that ordinary API tracing could not explain.

One captured termination trace showed an `abort` event originating inside the RASP framework:
![image](/assets/img/ios-pentesting/bypass-ios-commercial-rasp/15.webp)

The backtrace passed through `RASP+0xb2fe5c` before reaching the system-level abort implementation. That gave me a concrete location in the framework to investigate further.

The filesystem diagnostics also captured checks against known jailbreak-related paths. Examples included:
![image](/assets/img/ios-pentesting/bypass-ios-commercial-rasp/16.webp)

These entries confirmed that the instrumentation was capturing filesystem checks associated with common jailbreak and instrumentation artifacts.

This broader view addressed a limitation from the earlier stages. A single API call, viewed in isolation, did not tell me which component initiated it or how it related to the application's blocking behavior.

By recording the API, its arguments, the calling module, and the backtrace together, I could build a much clearer picture of what was happening at runtime.

#### 4.3.9 Runtime Analysis Findings and Remaining Questions
By this point, the investigation had moved well beyond the initial Objective-C traces. I had identified several types of runtime behavior associated with both the application and its RASP framework:

- Native process-termination activity, including an observed `exit(-1)` invocation shortly after launch.
- Runtime interaction with dyld image-inspection APIs.
- Filesystem-based jailbreak checks originating from both the RASP framework and the application binary.
- Recurring framework offsets associated with the observed detection-related call paths.
- An initialization table in `__mod_init_func`, whose location and number of entries differed across the inspected applications.
- An observed `abort` call path originating from `RASP+0xb2fe5c`.
- Additional filesystem and process-related activity that required broader instrumentation to observe.

There were still limitations. Some Objective-C handlers were registered but never produced method-call traces. Some termination events had no usable backtrace. And because the native code was obfuscated, I could not assign a definitive role to every observed offset without further validation.

Even so, one thing had become clear: the protection could not be understood by looking at a single detection API or isolated function. The observed behavior involved several paths, including early framework initialization, filesystem checks, and process-control operations.

##### 4.3.9.1 Interpreting the Initialization Results Across Applications
After analyzing and bypassing the RASP implementation in the initial application, I extended the investigation to other applications using the same RASP product and version.

The goal was to see whether the same weakness could be reproduced across different integrations and to build a reusable script rather than one that depended on application-specific modifications. The aim was to make it adaptable to applications using the tested product and version, not to claim a universal bypass for every RASP deployment.

During this extended work, I found that the framework's initialization layout could differ between applications.

In the initial application, Mach-O inspection identified the `__DATA_CONST.__mod_init_func` section with a size of `0x58`, corresponding to 11 function pointers on ARM64. In a later application, runtime inspection reported a `__mod_init_func` section under `__DATA` with a size of `0x18`, corresponding to 3 function pointers.

The applications used the same RASP product and version, but their initialization sections did not have identical layouts. This does not imply a version mismatch or conflicting results. It shows that the way the framework is integrated can produce different binary layouts across applications.

That difference shaped the reusable approach: the script had to discover the initialization section and count its entries dynamically, instead of relying on a fixed address or a hardcoded count.

##### 4.3.9.2 Runtime Analysis Limitations
Runtime tracing revealed several important behaviors, but it did not answer every question about the framework's internal logic.

For example, imported dyld APIs alone did not prove that the framework registered or executed an image-loading callback. Likewise, observing termination-related APIs did not establish that one specific function caused every termination event.

Some instrumentation attempts also ended before the expected callbacks could produce useful traces. As a result, the exact path behind every early termination remained unresolved.

I therefore kept the analysis focused on what the experiments directly demonstrated: filesystem checks, observed termination behavior, initialization entries, and the ability to locate those entries at runtime.

##### 4.3.9.3 From Runtime Investigation to Bypass Validation
By this stage, I had a clearer picture of the framework's initialization behavior and several checks involved in its protection mechanisms.

Testing other applications using the same RASP product and version also let me examine whether the findings extended beyond the original target.

The next phase moved from observing the protection to actively testing a reusable bypass across different integrations. The implementation and validation are covered in the next section: **Bypass Methodology**.

## Bypass Methodology
With the runtime behavior better understood, I moved on to developing a practical bypass.

Instead of patching detection functions one by one, I wanted to find a way to neutralize the protection without breaking the application's normal execution.

It took several iterations. The first attempts either failed or produced only a partial result. Each one helped narrow down what was and was not working.

I also wanted to know whether the final approach could be reused across multiple applications integrating the same RASP product and version, rather than being tied to a single target.

### 5.1 Initial Bypass Attempts and Partial Results
I began with attempts to remove or neutralize the protection directly. Neither approach initially produced an application that remained fully functional, but each revealed something useful about how the protection behaved.

First, I tried removing the RASP framework from the application binary using Ghidra, then rebuilding and re-signing the IPA. On paper, this seemed like the most direct route: remove the protection component and launch the modified app.

In practice, the application crashed at launch. This suggested that some form of integrity validation might be involved, although I did not independently confirm the exact cause. Removing the framework was therefore not a viable path forward.

Next, I targeted the browser redirect triggered by the protection. I hooked `UIApplication`'s `openURL` method with Frida to stop the app from opening the RASP block-page URL.

The hook did intercept the redirect, as the Frida output confirmed. But the application still terminated. Blocking the redirect alone did not stop the underlying enforcement behavior.

I then tried patching selected function entries inside `RxeSwift` at runtime using Frida. I replaced the targeted entries with ARM64 `RET` instructions, aiming to stop the corresponding detection or enforcement paths from continuing.

This changed the outcome. Instead of terminating shortly after launch or redirecting to the browser, the application reached the login screen without crashing.

![image](/assets/img/ios-pentesting/bypass-ios-commercial-rasp/17.webp)

Reaching the login screen looked promising, but the application was still not usable. I could not perform basic actions such as changing the language or entering login credentials. The process stayed alive, yet the interface appeared frozen.

This was a **partial bypass, not a functional one**. The patches prevented the observed termination behavior, but they did not preserve normal application functionality. The premature returns may have interfered with execution paths the app needed, although I had not established the exact cause of the freeze.

That was an important lesson from the early attempts: keeping the process alive or blocking a redirect does not, by itself, mean the protection has been bypassed. The application must also retain its normal execution flow and remain usable.

### 5.2 Preparing the Runtime Instrumentation Environment
Before I could develop the final approach, I needed a reliable instrumentation environment. The application's early termination behavior had made it difficult to use Frida consistently and continue examining the protection.

I used a RootHide tweak to make Frida usable in the jailbroken environment. This allowed me to resume tracing and collect runtime information.

To be clear, RootHide was an instrumentation aid it was **not** the mechanism that bypassed the RASP. Its role was to let me continue the investigation with Frida.

With that distinction established, I could focus on the framework's initialization process and how to stop its protection routines from running during startup.

### 5.3 Achieving a Functional Runtime Bypass
The breakthrough came from revisiting the framework's `__mod_init_func` section. This Mach-O section contains pointers to initialization routines that run when the framework is loaded.

In the initial application, the section was under `__DATA_CONST` and measured `0x58` bytes. On ARM64, that corresponded to 11 initializer entries.

This suggested a different strategy. Rather than patching individual functions after the framework had begun executing, I could target the initializer table before those routines ran.

I spawned the application in a suspended state with Frida, located the RASP framework, and modified its initialization entries before execution continued.

I then allocated a small ARM64 stub containing a `RET` instruction and redirected each initializer pointer to that stub. When the dynamic loader reached those entries, execution returned immediately instead of entering the original initializer routines.

```javascript
var stub = Memory.alloc(Process.pageSize);
Memory.protect(stub, Process.pageSize, "rwx");
stub.writeU32(0xD65F03C0); // ARM64: RET

for (var i = 0; i < initCount; i++) {
    var slot = initTableAddr.add(i * 8);
    Memory.protect(slot, 8, "rw-");
    slot.writePointer(stub);
}
```
The script also retained an `openURL` hook as an additional safeguard against browser redirects. The core bypass, however, was the redirection of the framework's initializer pointers.

![image](/assets/img/ios-pentesting/bypass-ios-commercial-rasp/18.webp)

This time, the result was different: the application launched, reached the login screen, and remained interactive. Unlike the earlier patches, this approach did not leave the interface frozen.

With the RASP initialization neutralized, I was then able to bypass the application's jailbreak detection and SSL pinning. This allowed normal interaction with the app and inspection of its network traffic.

![image](/assets/img/ios-pentesting/bypass-ios-commercial-rasp/19.webp)

### 5.4 Developing a Reusable Bypass
Once the bypass worked in the initial application, I wanted to test whether the same technique would work against other apps using the same RASP product and version.

I did not want a separate, application-specific script for every target. The aim was to build one reusable Frida script that could find the framework's initialization table and process its entries dynamically.

That meant moving away from fixed addresses and hardcoded initializer counts. The script was extended to inspect the loaded framework's Mach-O structure, locate `__mod_init_func`, determine the number of entries, and redirect their pointers to the return stub.

But neutralizing initialization was not the only part of the reusable approach. Further tracing showed that jailbreak-related checks could still be performed through filesystem APIs. To handle those paths, I added a **Fake File Checks** layer.

This layer intercepts APIs commonly used to check whether files or directories exist. It covers `access`, `stat`, `lstat`, and `open`, along with selected `NSFileManager` methods such as `fileExistsAtPath:`.

The script keeps a list of known jailbreak-related path patterns. If an intercepted call matches one of those patterns, the hook returns a result indicating that the file or directory is unavailable. At the C API level, the function returns `-1`; the corresponding `NSFileManager` checks return `NO`. Calls involving paths outside the configured patterns are passed to the original implementations.

The checks are selective: ordinary filesystem operations continue through the original APIs, while the targeted jailbreak artifacts are made to appear unavailable.

The script also includes handling for process-related behavior. It hooks termination functions such as `abort`, `exit`, and `_exit`, and includes additional handling for `fork`. These components address other termination and detection paths encountered during the investigation.

One important finding emerged during this stage: applications using the same RASP product and version did not necessarily have the same Mach-O layout.

The initial application had 11 entries under `__DATA_CONST.__mod_init_func`. Another application had only 3 entries under `__DATA.__mod_init_func`, with a section size of `0x18` bytes.

![image](/assets/img/ios-pentesting/bypass-ios-commercial-rasp/20.webp)

In other words, the same RASP solution could appear in different applications with different binary layouts. A reusable script therefore could not depend on a fixed address, a specific segment name, or a predefined number of entries.

By locating the section and counting its entries at runtime, the script could adapt to these differences without manual changes for each application.

### 5.5 Cross-Application Validation
The final step was to test the reusable script against multiple applications using the same RASP product and version.

I tested it against several applications, including targets with different initializer-table layouts. The same general approach successfully neutralized the RASP initialization and allowed the applications to launch and operate normally.

This showed that the bypass was not tied to the original application's binary layout. The script could locate the relevant initialization section dynamically and handle different numbers of entries across applications.

The tests demonstrated that the approach could be reused against multiple applications protected by the same RASP product and version, rather than serving as a one-off bypass for a single target.

The key is that the script targets the framework's initialization mechanism not a fixed, application-specific address.

## Conclusion
This investigation showed how static analysis and runtime instrumentation can work together to uncover and bypass a commercial iOS RASP solution. By locating the framework's `__mod_init_func` section and redirecting its initializer pointers, I achieved a functional bypass that preserved normal application behavior.

The resulting Frida script dynamically handles different initializer-table layouts and was successfully tested against multiple applications using the same RASP product and version. After bypassing the RASP, I was also able to bypass the applications' jailbreak detection and SSL pinning, interact with them normally, and inspect their network traffic.

Like **Phinks** building power with every rotation of his arm, each tracing session brought me closer to understanding the RASP's inner workings. Every hook, every trace, and every failed attempt added another piece to the puzzle.

**Sometimes, the breakthrough isn't about hitting harder. It's about knowing exactly where to strike.**

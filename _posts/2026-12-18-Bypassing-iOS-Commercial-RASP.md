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

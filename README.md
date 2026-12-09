# PE-Manual-Mapper

## Overview

I built this project to get a better grasp of Windows Loader internals. It isn't meant to reinvent the wheel or show off a new evasion PoC, just to manually replicate what `LoadLibraryA` does to load a DLL into a remote process without going through the OS loader.

The main point of this write-up is to compare standard DLL loading in virtual memory against the artifacts left behind by Manual Mapping (`PEB`, `VAD`, `Working Set`, and threads) using `System Informer`, `Moneta`, and `PE-sieve`. Links to these tools are listed at the end.

### Lab Environment
* **OS:** Windows 10 x64
* **Target Process:** `notepad++.exe` (x64)
* **Test Payload:** C++ test DLL that spawns a console (openConsole.dll)
* **Analysis Tools:** `System Informer`, `Moneta` v1.0, `PE-sieve`

## Part 1: What a Legitimate DLL Looks Like

I started by running `Moneta` and `PE-sieve` on `notepad++.exe` to make sure I had a clean baseline. Neither tool flags any anomalies in the target process.

![PE-sieve baseline](assets/image_PE-sieve_baseline.png)
![Moneta baseline](assets/image_Moneta_baseline.png)

In `System Informer`'s `Modules` tab (which reflects `PEB_LDR_DATA` in the `PEB`), let's use `mimeTools.dll` as an example. Like any DLL loaded by the Windows Loader, it's properly listed with its `Base Address` (pointing to its PE header) and total size in virtual memory.

![System Informer Modules baseline](assets/baseline_modules.png)

Switching to the `Memory` tab shows how the DLL is laid out in virtual memory:

* **Type & Disk Backing:** Every region is mapped as `MEM_IMAGE` and backed by the file on disk (visible in the `Use` column).
* **Strict Protections:** Read-only sections (PE header, `.rdata`, `.reloc`) are set to `R`, the executable `.text` section is `RX`, and `.data` is `RW`.
* **Working Set:** Code and read-only pages stay in `Shareable WS`, while `Private WS` only covers process-specific data (`.data` and pages touched by Copy-on-Write).

![System Informer Memory baseline](assets/baseline_memory.png)

## Part 2: What a Manually Mapped DLL Looks Like

In the `Modules` tab, `openConsole.dll` is simply missing. Since the mapper bypasses the Windows Loader (`LoadLibraryA`), the DLL never gets registered in the target process's `PEB`.

![System Informer Modules after mapping](assets/mapped_modules.png)

In the `Memory` tab, jumping to the `Base Address` returned by the mapper (`0x1a050b70000`) makes the anomaly stand out right away:

* **Type & Disk Backing:** The region is mapped as `MEM_PRIVATE` with an empty `Use` column. Nothing backs it on disk, leaving a block of `Unbacked Memory`.
* **Size & Protections:** The whole `148 kB` block (matching the `0x25000`-byte `SizeOfImage`) sits in `RWX`, with no separation between code and data.
* **Working Set:** Unlike `mimeTools.dll`, the entire region lives in `Private WS`, with zero shareable pages.

![System Informer Memory after mapping](assets/mapped_memory.png)

Finally, in the `Threads` tab, the thread spawned by the DLL (`TID 16608`) shows up with a raw `Start Address` (`0x1a050b810e6`) that doesn't resolve to any loaded module.

![System Informer Threads after mapping](assets/mapped_threads.png)

Checking its `Call Stack` reveals two more red flags:

* **Unresolved frame:** Below the legitimate `Sleep` calls (`ntdll.dll!NtDelayExecution` and `KernelBase.dll!SleepEx`), frame `#2` points to a raw address (`0x1a050b816a3`) right inside the `Unbacked Memory` region.
* **Truncated stack:** Stack walking stops dead at that address instead of unwinding down to the normal Windows thread root (`BaseThreadInitThunk` / `RtlUserThreadStart`), because the exception table (`.pdata`) required for x64 `Stack Unwinding` was never registered.

![System Informer Thread Call Stack](assets/mapped_stack.png)

## Part 3: Automated Detection with Moneta and PE-sieve

In the previous part, spotting the anomaly in `System Informer` was easy because I already knew the `Base Address` returned by the mapper. In practice, an analyst doesn't know where to look across hundreds of memory pages.

`Moneta` works by correlating memory regions, the `Working Set`, and thread `Start Addresses` to flag IOCs. It automatically picks up the mapped DLL's memory range with two alerts: `Abnormal private executable memory` and `Thread within non-image memory region` on the thread seen earlier. Even if the mapper had restricted `.text` to `RX` instead of leaving everything `RWX`, it would still get flagged since it's executable code sitting in `MEM_PRIVATE`.

![Moneta after mapping](assets/mapped_moneta.png)

`PE-sieve` goes further by looking directly at the contents of suspicious executable regions. After scanning the `Working Set` and threads, it finds the unbacked region and spots intact PE headers at the start of the allocation, classifying it as `Implanted PE: 1` instead of raw `Shellcode`. It also dumps the DLL straight from RAM to disk (`1a050b70000.dll`) in `REALIGNED` mode, adjusting the section headers to match the memory layout so you can drop it straight into a static analysis tool like `IDA Pro` without any manual fixing.

![PE-sieve after mapping](assets/mapped_pesieve.png)

## Conclusion

Replicating the Windows Loader from Ring 3 lets you run a DLL without leaving a trace in the `PEB`, but it isn't enough to hide where it came from. Since the memory is allocated manually in user-mode, you can't fake the kernel-managed metadata (especially the disk-backed `MEM_IMAGE` mapping in the `VAD`), which leaves the implant wide open to tools like `Moneta` and `PE-sieve`.

That's exactly why more advanced techniques like `Module Stomping` and `Threadless Injection` exist: to avoid running code out of `MEM_PRIVATE` or starting a thread inside `Unbacked Memory`.

## Tools & References

* [System Informer](https://github.com/winsiderss/systeminformer)
* [Moneta](https://github.com/forrest-orr/moneta)
* [PE-sieve](https://github.com/hasherezade/pe-sieve)

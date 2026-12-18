/*
 * celllysis/capability_ids.h - THE CAPABILITY WORDS: enum kgenome_nucleo_cap, each with
 * what it means and what it is read from. The field layout is capability_word.h.
 *
 */
#ifndef KGENOME_CAPABILITY_IDS_H
#define KGENOME_CAPABILITY_IDS_H

#include <stdint.h>

#include "capability_word.h"

enum kgenome_nucleo_cap {
	KGENOME_NUCLEO_NONE = 0,
	KGENOME_NUCLEO_ALLOC = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_MEM, KGENOME_CA_MEM_ALLOC),        /* a mapping, without execute permission */
	KGENOME_NUCLEO_ALLOC_EXEC = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_MEM, KGENOME_CA_MEM_ALLOC_EXEC),   /* ... with it - mmap/mprotect and PROT_EXEC */
	KGENOME_NUCLEO_NET_OPEN = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_NET, KGENOME_CA_NET_OPEN),     /* socket */
	KGENOME_NUCLEO_NET_CONNECT = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_NET, KGENOME_CA_NET_CONNECT),
	KGENOME_NUCLEO_NET_ACCEPT = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_NET, KGENOME_CA_NET_ACCEPT),
	/*
	 * TAKING AN ADDRESS ON THIS MACHINE - bind.
	 *
	 * SPLIT OUT OF KGENOME_NUCLEO_NET_OPEN, which said `net-open` over
	 * `bind()` and meant nothing of the sort. Opening a socket makes an
	 * endpoint; binding one chooses WHERE ON THIS HOST it answers.
	 */
	KGENOME_NUCLEO_NET_BIND = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_NET, KGENOME_CA_NET_BIND),
	/*
	 * AND WAITING TO BE CALLED - listen.
	 *
	 * SEPARATE FROM BIND, and the signatures are the argument:
	 *
	 *     bind(fd, struct sockaddr *addr, socklen_t len)
	 *     listen(fd, int backlog)
	 *
	 * bind carries an ADDRESS and listen carries only how deep the
	 * queue is. A bind on its own is a datagram socket picking its
	 * source port, or a client choosing which interface it goes out of
	 * - neither of them a service. listen is the one that says this
	 * program is waiting to be reached, and that is the fact worth its
	 * own word: a bot that connects out and a bot that waits are two
	 * shapes, and `net-open, net-bind, net-listen, net-accept` says
	 * which one this is at every step.
	 *
	 * They were ONE word here for a revision, on the argument that a
	 * listen always follows a bind so the pair is one act. The
	 * arguments say otherwise - the reverse does not hold, and the
	 * half that does not hold is exactly the one a rule needs to tell
	 * apart.
	 */
	KGENOME_NUCLEO_NET_LISTEN = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_NET, KGENOME_CA_NET_LISTEN),
	/*
	 * READING AND WRITING A DESCRIPTOR - the words are `file-read` and
	 * `file-write`, beside `file-open`. They read as plain `read` and
	 * `write` for a while, which said the verb and left out what it was
	 * done to; the socket half has its own pair - see KGENOME_NUCLEO_NET_READ.
	 */
	KGENOME_NUCLEO_READ = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_FILE, KGENOME_CA_FILE_READ),
	KGENOME_NUCLEO_WRITE = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_FILE, KGENOME_CA_FILE_WRITE),
	/* Through a descriptor, source unknown - see KGENOME_CG_IO. */
	KGENOME_NUCLEO_MEM_READ = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_IO, 1u),
	KGENOME_NUCLEO_MEM_WRITE = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_IO, 2u),
	/*
	 * THE DESCRIPTOR WILL NOT BLOCK - fcntl(fd, F_SETFL, flags | O_NONBLOCK).
	 *
	 * A refinement by argument, the way ALLOC_EXEC refines ALLOC: fcntl is
	 * not a word of its own here, only the one thing it can say that matters
	 * is. A program that connects a socket it has made non-blocking is one
	 * that goes on to do something else while the connection completes - a
	 * select loop, a scanner with thousands of sockets, a bot polling for
	 * its master. Alone it is every event loop; as a step between a socket
	 * and its connect it is how Mirai dials out.
	 */
	KGENOME_NUCLEO_FD_NONBLOCK = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_IO, 3u),
	/*
	 * THE SENDER BUILDS ITS OWN IP HEADER - setsockopt(fd, IPPROTO_IP,
	 * IP_HDRINCL, 1). On a raw socket this is what turns "send a protocol" into
	 * "send any packet": the program writes the version, the length, the
	 * source address. A refinement by argument like FD_NONBLOCK above.
	 */
	KGENOME_NUCLEO_NET_HDRINCL = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_NET, KGENOME_CA_NET_HDRINCL),
	KGENOME_NUCLEO_FILE_OPEN = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_FILE, KGENOME_CA_FILE_OPEN),
	KGENOME_NUCLEO_MEMFD = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_MEM, KGENOME_CA_MEM_MEMFD_CREATE),        /* a file that never touches a filesystem */
	/*
	 * RUNNING A FILE - execve, execveat. The word is `exec-file`, which
	 * pairs with `exec-register` for running memory; `exec-image` named
	 * neither half of that distinction.
	 */
	KGENOME_NUCLEO_EXEC_IMAGE = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_PROC, KGENOME_CA_PROC_START),
	KGENOME_NUCLEO_SPAWN = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_PROC, KGENOME_CA_PROC_FORK),        /* fork/vfork/clone - a separate ADDRESS SPACE */
	/*
	 * A THREAD, WHICH IS NOT A SMALLER PROCESS.
	 *
	 * clone with CLONE_THREAD, pthread_create, CreateThread. Separate from
	 * SPAWN because the two are different powers for the rules that care:
	 * a dropper forks, runs something else and is done, while a FLOODER
	 * needs threads - they share the descriptor table and the address
	 * space, which is the whole reason it uses them. "Spawned something in
	 * a loop" cannot tell those apart and both of them do it.
	 *
	 * A thread created by a syscall is clone with the flag; one created
	 * through libc is a name. Both land here.
	 */
	KGENOME_NUCLEO_THREAD = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_PROC, KGENOME_CA_PROC_THREAD_CREATE),
	/*
	 * A RAW SOCKET - socket(.., SOCK_RAW, ..).
	 *
	 * Separate from NET_OPEN for the same reason ALLOC_EXEC is separate
	 * from ALLOC: it is a different power, not a different spelling. It
	 * needs CAP_NET_RAW, it lets the program write its own IP and TCP
	 * headers, and the reason to want that is to send packets a socket
	 * would not - a SYN flood, a spoofed source, a scan. Ordinary software
	 * asks for one about as often as it asks for ptrace.
	 */
	KGENOME_NUCLEO_NET_RAW = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_NET, KGENOME_CA_NET_OPEN_RAW),
	KGENOME_NUCLEO_SLEEP = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_BARE, KGENOME_CA_BARE_SLEEP),
	/*
	 * REACHING INTO ANOTHER PROCESS - and the three of these are the
	 * Windows half of what ptrace is on Linux, split because the three
	 * steps are separately observable there and a rule wants them apart.
	 *
	 * PTRACE is the handle: ptrace(ATTACH), OpenProcess. PROC_MEM is
	 * writing or reading that process's memory. PROC_EXEC is making it
	 * run something: CreateRemoteThread, SetThreadContext, an APC queued
	 * onto its thread. "Opened a handle" is what a debugger and a task
	 * manager do; "opened a handle, wrote its memory and made it run" is
	 * not, and the vocabulary has to be able to say the difference.
	 */
	KGENOME_NUCLEO_PTRACE = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_PROC, KGENOME_CA_PROC_OPEN),
	KGENOME_NUCLEO_PROC_MEM = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_PROC, KGENOME_CA_PROC_MEM_ACCESS),
	KGENOME_NUCLEO_PROC_EXEC = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_PROC, KGENOME_CA_PROC_CONTROL),
	/*
	 * RESOLVING AN IMPORT AT RUN TIME - GetProcAddress, dlsym.
	 *
	 * Measured over the PE objects here that produced no chain at all:
	 * GetProcAddress appears in 148 of them and LoadLibrary in 125, which
	 * makes it the commonest thing the vocabulary could not say. It is
	 * also what a loader does INSTEAD of having an import table, so its
	 * absence from a table and its presence in the code is the same fact
	 * seen twice.
	 *
	 * NOT A VERDICT ON ITS OWN, and more plainly than most: ordinary
	 * Windows software resolves imports this way all day. It is here to
	 * be ONE term among several, which is what every measured rule in
	 * this tree turned out to need.
	 */
	KGENOME_NUCLEO_RESOLVE = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_LIB, KGENOME_CA_LIB_API_RESOLVE),
	/*
	 * LOADING A LIBRARY - LoadLibrary, LdrLoadDll, dlopen.
	 *
	 * SPLIT OUT OF KGENOME_NUCLEO_RESOLVE, which covered both halves of the
	 * same two-step and could say neither. Loading a library BRINGS CODE
	 * IN; resolving a symbol finds an address in code already there.
	 * They are ordered - the load comes first and the lookup needs it -
	 * and a chain that writes them with one word cannot show the order
	 * or the link between them. `lib-open` then `lib-resolve`, with the
	 * handle carrying the edge, is what the program did.
	 */
	KGENOME_NUCLEO_LIB_OPEN = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_LIB, KGENOME_CA_LIB_LOAD),
	/*
	 * TURNING A NAME INTO AN ADDRESS ON THE NETWORK - gethostbyname,
	 * getaddrinfo.
	 *
	 * ALSO SPLIT OUT OF KGENOME_NUCLEO_RESOLVE, and this one was the worst of
	 * the three: a DNS lookup and a GetProcAddress have nothing in
	 * common but the English word, and the chain printed `resolve` in
	 * the middle of a socket sequence where it meant a domain name.
	 *
	 * AND IT IS NOT KGENOME_NUCLEO_NET_ADDR either, which is the family it sits
	 * in. NET_ADDR is a program BUILDING an address it already knows -
	 * inet_addr, htons - and this is a program ASKING for one it does
	 * not. That is the difference between a hardcoded C2 and a domain,
	 * which is the difference between a sample that dies with its IP and
	 * one whose operator can move it.
	 */
	KGENOME_NUCLEO_DNS = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_NET, KGENOME_CA_NET_GETADDR),
	/*
	 * WRITING TO THE REGISTRY - RegSetValueEx and the key creation that
	 * precedes it. Reads are deliberately not here: a program reading its
	 * own configuration is every program.
	 */
	KGENOME_NUCLEO_REG_SET = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_REG, KGENOME_CA_REG_SET),
	/*
	 * AND THREE WORDS THE KERNEL SIDE NEEDS, because a loadable module
	 * makes no syscalls at all - it IS the other side of them.
	 *
	 * A .ko has no mmap, no socket and no write. What it has is a list of
	 * UNDEFINED SYMBOLS, which is the same kind of declaration a PE import
	 * table is, read the same way - see kgenome_nucleo_cap_of_name. The three
	 * things a kernel rootkit cannot avoid doing have names there, and
	 * those names cannot vary, because they are the kernel's.
	 *
	 * MEASURED, against 1497 real kernel modules from two kernels on one
	 * machine and six distinct LKM rootkits:
	 *
	 *     prepare_creds -> commit_creds        5 of 6     0 of 1497
	 *     register_kprobe                      5 of 6     0 of 1497
	 *         (the word it got was wrong twice - see KGENOME_NUCLEO_KPROBE_REG)
	 *     list surgery, old spelling           2 of 6     0 of 1497
	 *     list surgery, _or_report spelling       -     255 of 1497
	 *
	 * The last row is why the third word is COMMON and not RARE, and it is
	 * the trap worth naming: `__list_del_entry_valid` resolves to nothing
	 * on 1497 clean modules, but the kernel renamed it to
	 * `__list_del_entry_valid_or_report` and the new name is in 17% of
	 * them. A rule written against the first name is a rule about one
	 * kernel version, not about hiding.
	 *
	 * WHAT THIS MEASUREMENT IS NOT: six samples, of three lineages. It is
	 * enough to choose the words with; it is not a corpus.
	 */
	/*
	 * CREDENTIALS PREPARED, AND CREDENTIALS INSTALLED. TWO WORDS.
	 *
	 * prepare_creds and prepare_kernel_cred BUILD a credential struct and
	 * hand it back; nothing has changed when they return, and a module
	 * that calls one and drops the result has escalated nothing.
	 * commit_creds is the moment it takes effect.
	 *
	 * ONE WORD FOR BOTH COULD NOT SAY THE THING THAT MATTERS. "give me
	 * root" is prepare -> edit -> commit, a VALUE passing from the first
	 * to the last; under a single `cred-modify` that tree is two nodes of
	 * the same word and says no more than "credentials twice". The link is
	 * the evidence, and a link needs two ends that can be told apart.
	 *
	 * Measured: 0 of 900 clean kernel modules on either side, and 1 of 900
	 * for prepare_kernel_cred.
	 */
	KGENOME_NUCLEO_CRED_PREPARE = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_CRED,
					  KGENOME_CA_CRED_PREPARE),
	/* commit_creds / set_current_groups - the moment the new credentials
	 * become the process's own. */
	KGENOME_NUCLEO_CRED_SET = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_CRED, KGENOME_CA_CRED_MODIFY),
	/* The ftrace filter calls, register_kretprobe, text_poke,
	 * set_memory_rw - putting code of one's own in the path of somebody
	 * else's. NOT register_kprobe; see KOF_NUCLEO_KSYM_RESOLVE. */
	KGENOME_NUCLEO_HOOK = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_KMOD, KGENOME_CA_KMOD_HOOK),
	/*
	 * A KPROBE PUT ON, AND A KPROBE TAKEN OFF. TWO WORDS, NOT ONE.
	 *
	 * The first word written here was `kmodule-resolver`, because in
	 * Diamorphine the pair IS a symbol lookup:
	 *
	 *     register_kprobe(&kp);     // kp.symbol_name = "..."
	 *     fn = kp.addr;             // the address is the point
	 *     unregister_kprobe(&kp);   // and the probe goes away again
	 *
	 * That was still the old mistake in a new spelling. "Resolver" is
	 * what the pair is FOR; register is what the call DOES. A kprobe whose
	 * pre_handler rewrites registers calls the same function and is a
	 * hook, so a word that says "resolver" asserts a purpose the import
	 * table cannot know.
	 *
	 * AND ONE WORD FOR BOTH HALVES MAKES THE PAIR UNSAYABLE. A diagnose
	 * links a parent to a child by capability; with register and
	 * unregister under one word, "registered and then removed" and
	 * "registered twice" are the same tree. The IDIOM is the evidence, so
	 * the idiom has to be expressible, so the halves need different words.
	 *
	 * Measured on 900 clean kernel modules from this machine: 0 of 900 on
	 * each side.
	 */
	KGENOME_NUCLEO_KPROBE_REG = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_KMOD,
					KGENOME_CA_KMOD_KPROBE_REG),
	KGENOME_NUCLEO_KPROBE_UNREG = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_KMOD,
					  KGENOME_CA_KMOD_KPROBE_UNREG),
	/*
	 * A COPY ACROSS THE USER/KERNEL BOUNDARY, WHICH IS NOT FILE I/O.
	 *
	 * copy_from_user and copy_to_user were mapped to file-read and
	 * file-write. Nothing about them touches a file: they move bytes
	 * between kernel memory and a userspace address, with the access
	 * checks that crossing needs. The sibling rows are the ones that
	 * really are file I/O - kernel_read, vfs_read, kernel_write, vfs_write
	 * all take a struct file - and keeping those apart from these is the
	 * whole reason to have separate words.
	 *
	 * IT MATTERS FOR WHAT A RULE CAN SAY. A hooked getdents copies a
	 * directory listing OUT to userspace after editing it, which is the
	 * rootkit; a driver copying an ioctl argument IN is not. Under
	 * file-read/file-write both read as ordinary file traffic and the
	 * distinction cannot be written down.
	 *
	 * COMMON, and the numbers say so: 65 and 68 of 900 clean modules, so
	 * roughly one in thirteen. A term, never a verdict.
	 */
	KGENOME_NUCLEO_COPY_FROM_USER = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_KMOD,
					    KGENOME_CA_KMOD_COPY_FROM_USER),
	KGENOME_NUCLEO_COPY_TO_USER = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_KMOD,
					  KGENOME_CA_KMOD_COPY_TO_USER),
	/*
	 * A KERNEL SYMBOL FOUND BY NAME - AND IT IS NOT dlsym.
	 *
	 * kallsyms_lookup_name shared KGENOME_NUCLEO_RESOLVE with dlsym and
	 * GetProcAddress on the reasoning that both turn a name into an
	 * address. They do, and the reach is not the same: dlsym can only
	 * return what a library EXPORTED, while kallsyms_lookup_name returns
	 * ANY symbol the kernel knows, exported or not. sys_call_table is not
	 * exported to anybody, and that is precisely the one a rootkit asks
	 * for. A word that cannot tell "looked up an export" from "looked up
	 * something nobody exported" has lost the fact that matters.
	 *
	 * __symbol_get GETS ITS OWN WORD FOR THE SAME REASON, the other way
	 * round: it reaches only what another module exported, and it takes a
	 * reference on that module while it does. It CANNOT reach
	 * sys_call_table. Measured, the rarity follows the reach:
	 * kallsyms_lookup_name 0 of 900 clean modules, __symbol_get 12 of 900.
	 *
	 * AND NEITHER IS REACHABLE BY SYMBOL IN THE SAMPLE THAT MOTIVATED
	 * THEM. Since 5.7 the kernel stopped exporting kallsyms_lookup_name,
	 * so Diamorphine gets its address through a kprobe and the name
	 * survives only as a DATA STRING. These words are for the modules
	 * that still import it - the pre-5.7 lineage - and for the code route
	 * when there is one. See KGENOME_NUCLEO_KPROBE_REG for what replaced it.
	 */
	KGENOME_NUCLEO_KSYM_LOOKUP = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_KMOD,
					 KGENOME_CA_KMOD_KSYM_LOOKUP),
	KGENOME_NUCLEO_SYMBOL_GET = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_KMOD,
					KGENOME_CA_KMOD_SYMBOL_GET),
	/* Taking an entry out of a kernel list: the module list, the task
	 * list, a directory's. Ordinary code does it too - see the measurement
	 * above - so this is a term and never a verdict. */
	KGENOME_NUCLEO_LIST_HIDE = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_KMOD, KGENOME_CA_KMOD_LIST_EDIT),
	/*
	 * A PROTECTION TURNED OFF, AND IT HAS NO NAME TO MATCH.
	 *
	 * `mov cr0, reg` with the write-protect bit cleared is how a kernel
	 * rootkit makes the kernel's own text writable before it patches a
	 * syscall table. Diamorphine calls that step "unprotect memory" in
	 * its source, and the compiled form is INLINE ASSEMBLY: no undefined
	 * symbol, nothing in any import table, invisible to every word above.
	 *
	 * So this one is read from the INSTRUCTION, which the x86 sweep can
	 * do and the name tables cannot. Measured: four of seven distinct LKM
	 * rootkits carry `mov cr,reg`, against 3 of 898 loadable modules from
	 * two live kernels - 0.33%, and the three are what they sound like,
	 * the modules that manage the CPU.
	 *
	 * WHY IT IS NOT FOLDED INTO HOOK. Hooking is putting code in a path;
	 * this is removing the obstacle to doing so. A rootkit does both and
	 * an ordinary module does neither, but they are two acts and a chain
	 * that can say both is worth more than one that says "hook" twice.
	 */
	KGENOME_NUCLEO_PROT_OFF = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_KMOD, KGENOME_CA_KMOD_CR_WRITE),
	/*
	 * AN ADDRESS OR A PORT BUILT BY HAND.
	 *
	 * htons, htonl, inet_addr, inet_aton, inet_pton - the calls a program
	 * makes when it is assembling a sockaddr itself rather than being
	 * handed one by a resolver or a config file.
	 *
	 * CHOSEN BY THE RANKING AND NOT BY A GUESS, which matters because the
	 * same ranking rejected almost everything else. Over 1772 ELF malware
	 * objects against 20347 Linux binaries from this machine:
	 *
	 *     htons      5.2%  vs 0.06%      87x
	 *     ntohs      2.0%  vs 0.04%      50x
	 *     htonl      4.1%  vs 0.08%      51x
	 *     inet_addr 18.1%  vs 0.47%      38x
	 *
	 * Those are the four sharpest BEHAVIOUR names in the whole corpus.
	 * Everything that scored higher was toolchain - `__uClibc_main`,
	 * `_Jv_RegisterClasses`, `_gp_disp` - which separates perfectly here
	 * because the samples are old cross-compiled IoT builds and the clean
	 * side is a modern glibc distribution. A word made of those would
	 * mean "built with uClibc", and it would be right on this corpus and
	 * wrong on the first clean router firmware it met.
	 *
	 * WHAT IT IS NOT. It is not "talks to the network" - net-open already
	 * says that, and ordinary software resolves names all day. It is the
	 * program doing the resolver's job itself, which is what a bot with
	 * its address list compiled in has to do.
	 *
	 * AND THE RATES ABOVE ARE NOT WHAT A SCAN MEETS. They are rates
	 * within the objects that HAVE names, and malware here is statically
	 * linked while clean software is not - so per object the order
	 * reverses, 29 of 2416 botnet against 176 of 1260 clean. See
	 * the measured share below. The word is
	 * still worth having: it says something true that nothing else said,
	 * and what it is worth is a measurement and not a hope.
	 */
	KGENOME_NUCLEO_NET_ADDR = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_NET, KGENOME_CA_NET_ADDR),
	/*
	 * A PROCESS CHANGING WHAT IT LOOKS LIKE - prctl.
	 *
	 * prctl(PR_SET_NAME) is how a bot renames itself in the process
	 * table. Ordinary software does it too, which is why this is a term
	 * and not a verdict.
	 *
	 * setsid USED TO BE HERE AND IS NOT A DISGUISE. It leaves the
	 * controlling terminal, which is the first thing in every daemon
	 * ever written - the word claimed an intent the call does not carry.
	 * It is KGENOME_NUCLEO_BACKGROUND now.
	 *
	 * AND THE RATE THAT WAS QUOTED HERE WAS FOR BOTH OF THEM: 15.4% of
	 * ELF malware against 1.20% of clean, measured over the pair. It is
	 * not this row's rate and is not repeated as one - neither half has
	 * been measured alone, and the weight both carry is the parent's
	 * until one is. Same rule the THREAD/NET_RAW split kept.
	 *
	 * NOT REFINED BY THE OPTION, which is this row's real weakness. A
	 * name resolves to a capability before any argument is read - see
	 * the resolver in nucleo.c - so PR_SET_NAME and PR_SET_DUMPABLE
	 * and PR_CAPBSET_DROP all arrive as the same word. Reported rather
	 * than guessed at.
	 */
	KGENOME_NUCLEO_SELF_HIDE = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_PROC, KGENOME_CA_PROC_SELF_NAME),
	/*
	 * A PROCESS PUTTING ITSELF IN THE BACKGROUND - setsid.
	 *
	 * SPLIT OUT OF KGENOME_NUCLEO_SELF_HIDE, where it was the wrong word.
	 * setsid leaves the controlling terminal, so the program keeps
	 * running when the shell or the ssh session that started it closes.
	 * That is what every daemon does and what a payload does when it
	 * means to still be there tomorrow. It is not a disguise, and
	 * "self-hide" put an intent in the chain that the evidence does not
	 * hold.
	 *
	 * NEAR fork, NOT near prctl - see family() in diagnose.c. Forking
	 * and detaching are the same move for a program that wants to go on
	 * running without the thing that started it, which is why a variant
	 * that does one where another did the other is the same program.
	 */
	KGENOME_NUCLEO_BACKGROUND = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_PROC, KGENOME_CA_PROC_BACKGROUND),
	/*
	 * CONTROL LEAVING THROUGH A REGISTER, INTO MEMORY THIS PROGRAM MADE
	 * EXECUTABLE.
	 *
	 * Named for the MECHANISM and not for the destination, because the
	 * mechanism is what the sweep actually read: an indirect branch whose
	 * register holds what an earlier step returned - a page from mmap, a
	 * region from mprotect, a buffer from VirtualAlloc. "Into memory" is
	 * the consequence and is already said by the link.
	 *
	 * Nothing a compiler emits does this: a program's own code is in its
	 * own sections and is reached by direct branches.
	 *
	 * IT WAS A FLAG AND THAT WAS NOT ENOUGH. KGENOME_NUCLEO_F_EXECUTED says the
	 * same thing attached to the ALLOCATION, which puts the most telling
	 * fact of a stager in a footnote on a step that happens at the start
	 * - and leaves the chain with no step at the point where the program
	 * actually hands itself over. The msfvenom stager reads
	 * `mmap, socket, connect, sleep` and the thing it exists to do is
	 * absent. The flag stays, because a rule written against it still
	 * matches; this is the same fact given a position in the sequence.
	 *
	 * The link says WHICH step produced the memory - see
	 * the node's `from` link - so a reader sees `jump v1` and a rule can ask
	 * for the pair rather than for either half.
	 */
	KGENOME_NUCLEO_EXEC_REG = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_MEM, KGENOME_CA_MEM_EXEC),
	/*
	 * FINDING THE LIBRARIES WITHOUT ASKING THE LOADER.
	 *
	 * The evidence is a segment-relative read of the thread block at the
	 * offset the OS puts its loader data: fs:[0x30] on 32-bit Windows,
	 * gs:[0x60] on 64-bit. From there a program walks the module list
	 * itself and finds exports by hand.
	 *
	 * WHY THIS IS A CAPABILITY AND NOT A DECODE. The payloads that do it
	 * resolve each API by HASHING its name, and the hash is seeded per
	 * build: measured on one MSF evasion sample, the loop is seeded with
	 * 0xcd8099a0 where the stock one starts at zero, and not one of its
	 * eleven constants matches a table built for the stock algorithm.
	 * Chasing that is chasing a value the author picks - he can change
	 * the seed, the rotation, the whole function. What he cannot change
	 * is 0x30: the OS put the loader there and a program that looks
	 * somewhere else finds nothing.
	 *
	 * So this records THAT the program resolves its own imports, which
	 * is the behaviour, and says nothing about which ones - that is the
	 * part a rule does not need and cannot rely on.
	 *
	 * IT IS AN ATOM AND NOT A VERDICT. A packer does this, a reflective
	 * loader does this, and so does a little legitimate code that reads
	 * PEB->BeingDebugged. The combination is a rule's to ask for.
	 */
	KGENOME_NUCLEO_SELF_RESOLVE = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_LIB, KGENOME_CA_LIB_PEB_WALK),
	/*
	 * A STRING BEING FOLDED INTO A NUMBER INSIDE A LOOP.
	 *
	 * The companion of KGENOME_NUCLEO_SELF_RESOLVE and the reason the pair is
	 * worth more than either: having found the module list by hand, a
	 * payload matches each export by hashing its name, so no API name
	 * is anywhere in the file.
	 *
	 * READ AS A SHAPE. The literature calls it "ror 13" and 13 is
	 * exactly the part an author can change; so can the seed, which one
	 * measured sample sets to 0xcd8099a0 where the stock algorithm
	 * starts at zero. What survives is a rotate of a register that is
	 * also accumulated into, inside a loop over a string.
	 *
	 * ORDINARY CODE ROTATES TOO - a CRC, a hash table, a PRNG - which is
	 * why this is an atom and not a verdict, and why the loop is part of
	 * the test rather than the rotate alone.
	 */
	KGENOME_NUCLEO_NAME_HASH = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_LIB, KGENOME_CA_LIB_NAME_HASH),
	/*
	 * A CALL THROUGH A REGISTER THAT HOLDS THIS OBJECT'S OWN CODE.
	 *
	 * The third member of the set above, and the one that says what the
	 * other two are FOR. Having walked the loader data and hashed the
	 * names, the payload does not call the API it found by name - it
	 * calls a dispatcher it built itself, and picks the destination with
	 * a number:
	 *
	 *     call   next            ; next:
	 *     pop    ebp             ; ebp = my own address
	 *     ...
	 *     push   0xe719ffac      ; which one
	 *     call   *%ebp           ; the dispatcher
	 *
	 * SO THE CALL GRAPH IS EMPTY ON PURPOSE. Every API the program uses
	 * goes through one instruction, and a reader that follows names sees
	 * a body with no imports, no syscalls and nothing to say about it.
	 * Measured on one MSF evasion stager: nineteen API calls, zero of
	 * them visible as a call to anything.
	 *
	 * WHAT IS NOT RECORDED is which number was pushed. The hash seed is
	 * the author's to choose - the same sample reseeds it - so a rule
	 * that read the selector would be reading a value that changes
	 * between builds of the same payload. The shape does not change: he
	 * can move the seed but not the fact that he has to reach his own
	 * code without being told where it is.
	 *
	 * NOT THE SAME AS KGENOME_NUCLEO_EXEC_REG, which is a branch into memory an
	 * earlier step produced. This one is a branch into memory that was
	 * already there, and the two want different rules.
	 */
	KGENOME_NUCLEO_CALL_REG = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_LIB, KGENOME_CA_LIB_CALL_REGISTER),
	/*
	 * ================= EVENTS THE VOCABULARY HAD NO WORD FOR =========
	 *
	 * Found by reading the two name tables against what a program can
	 * actually ask an operating system for, rather than by meeting a
	 * sample. Every one of these is an event with a NAMED, SINGLE-PURPOSE
	 * entry point - which is the bar for being here. The ones left out are
	 * left out on purpose and listed at the end of this block.
	 */
	/*
	 * BULK ENCRYPTION OR DECRYPTION.
	 *
	 * The event ransomware is, and there was no word for it: a file read,
	 * a file write and a file open, which is also what a backup is. What
	 * separates them is the cipher in between, and both platforms have one
	 * narrow way to ask for it - CryptEncrypt / BCryptEncrypt on Windows,
	 * the EVP and AES entry points of OpenSSL on Linux.
	 *
	 * NOT A VERDICT: an updater checks signatures and a backup tool
	 * encrypts. Read against open-read-write-delete over a directory walk
	 * it is something else, and that reading is a rule's to make.
	 */
	KGENOME_NUCLEO_CRYPTO = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_CRYPTO, KGENOME_CA_CRYPTO_ANY),
	/*
	 * TAKING WHAT THE USER IS DOING - keystrokes, the clipboard, the
	 * screen.
	 *
	 * Spyware's defining event and the one least like anything else:
	 * SetWindowsHookEx with WH_KEYBOARD_LL, GetAsyncKeyState in a loop,
	 * GetClipboardData. A program that reads the keyboard outside its own
	 * window is doing one thing.
	 *
	 * WHAT IS DELIBERATELY NOT HERE is the screen. BitBlt and GetDC are
	 * how every drawing program on Windows draws, so a screenshot cannot
	 * be told from a repaint by the name, and putting them here would
	 * have made this word mean "has a window".
	 */
	KGENOME_NUCLEO_CAPTURE = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_INPUT, KGENOME_CA_INPUT_CAPTURE),
	/*
	 * INSTALLING ITSELF AS A SERVICE.
	 *
	 * Persistence that survives a reboot and runs as SYSTEM, and the SCM
	 * is the only way to ask for it. Installers do this too, which is why
	 * it is an atom; what it is NOT is ambiguous about what happened.
	 */
	KGENOME_NUCLEO_SVC_INSTALL = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_SERVICE, KGENOME_CA_SERVICE_INSTALL),
	/*
	 * PUTTING CODE IN THE KERNEL FROM USERLAND.
	 *
	 * init_module, finit_module and NtLoadDriver load a module; bpf()
	 * attaches a program the kernel will run on events. The second is here
	 * because the modern Linux implant is an eBPF one - it needs no module
	 * to be signed, it survives lsmod, and the vocabulary could not say it
	 * had happened.
	 *
	 * delete_module is the same word: taking a module out is how one
	 * rootkit unloads a monitor.
	 */
	KGENOME_NUCLEO_MOD_LOAD = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_KMOD, KGENOME_CA_KMOD_LOAD),
	/*
	 * A NAMED PIPE OR FIFO.
	 *
	 * How a backdoor is reached without a listening socket - the beacon
	 * that speaks over SMB, and the Unix reverse shell built out of
	 * `mkfifo` and two redirections. An anonymous pipe is NOT this word:
	 * every shell pipeline is one.
	 */
	KGENOME_NUCLEO_PIPE = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_PIPE, KGENOME_CA_PIPE_NAMED_CREATE),
	/*
	 * REMOVING A FILE, OR MOVING IT OUT FROM UNDER ITS NAME.
	 *
	 * The end of a dropper (delete the installer), the end of a wiper, and
	 * half of what ransomware does to the original. Ordinary software
	 * unlinks temporary files constantly, so this is COMMON company - it
	 * is here so that a chain can SAY it, not so that it can decide.
	 */
	KGENOME_NUCLEO_FILE_DELETE = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_FILE, KGENOME_CA_FILE_DELETE),
	/*
	 * CHANGING A FILE'S PERMISSIONS.
	 *
	 * Specifically: a dropper writes a payload and has to make it
	 * runnable. `write` then `chmod` on the same path is a shape, and
	 * without this word the second half was invisible.
	 */
	KGENOME_NUCLEO_PERM_SET = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_FILE, KGENOME_CA_FILE_PERM_SET),
	/*
	 * ASKING WHETHER IT IS BEING DEBUGGED.
	 *
	 * Only the entry points whose entire purpose is the question -
	 * IsDebuggerPresent, CheckRemoteDebuggerPresent, and hiding a thread
	 * from the debugger. The timing tricks are NOT here: GetTickCount and
	 * QueryPerformanceCounter are how every program measures anything.
	 */
	KGENOME_NUCLEO_ANTI_DEBUG = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_BARE, KGENOME_CA_BARE_ANTI_DEBUG),
	/*
	 * CHANGING WHAT THE PROCESS CAN SEE - chroot, pivot_root, setns,
	 * unshare.
	 *
	 * Two opposite uses and one event: a daemon locking itself down, and a
	 * container escape joining the host's namespaces. Which one it is
	 * depends on the direction and on what the process did next, so the
	 * word records that the boundary moved and leaves the rest to a rule.
	 */
	KGENOME_NUCLEO_JAIL = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_NS, KGENOME_CA_NS_CHANGE),
	/*
	 * ===== AND THREE MORE, FOUND BY MEASUREMENT RATHER THAN BY READING
	 * A HEADER. Every imported name in 10243 objects of two corpora was
	 * counted and the ones this vocabulary had no word for were ranked;
	 * what came out on top was C runtime boilerplate - CloseHandle,
	 * HeapAlloc, GetLastError - which is the exclusion policy below
	 * being right. These three are what was left after it.
	 */
	/*
	 * POINTING A STANDARD DESCRIPTOR SOMEWHERE ELSE.
	 *
	 * `dup2(sock, 0); dup2(sock, 1); dup2(sock, 2); execve("/bin/sh")`
	 * IS the Unix reverse shell, and the vocabulary could see the socket
	 * and the execve and not the three lines that join them. 217 of the
	 * measured objects import dup2 and nothing accounted for it.
	 *
	 * A shell does this too, for every pipeline it builds. What a shell
	 * does not do is reach the descriptor from a socket.
	 */
	KGENOME_NUCLEO_FD_REDIR = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_PROC, KGENOME_CA_PROC_FD_REDIRECT),
	/*
	 * SETTING A FILE'S TIMESTAMPS.
	 *
	 * There is one reason to write a time onto a file after writing the
	 * file, and it is so that the file does not look new. An archiver
	 * restoring an mtime is the honest use and it is a narrow one.
	 */
	KGENOME_NUCLEO_TIMESTOMP = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_FILE, KGENOME_CA_FILE_TIMESTAMP_SET),
	/*
	 * READING THE LIST OF RUNNING PROCESSES.
	 *
	 * Held out of the exclusion list below, which rejects directory
	 * enumeration, because the two are not alike: readdir is how every
	 * program walks a folder, while CreateToolhelp32Snapshot exists to
	 * do this and nothing else. Measured at about 2% of the objects
	 * here, against readdir's 4% in a corpus where readdir is also what
	 * every archiver calls.
	 *
	 * WHAT IT IS FOR, either way: finding a process to inject into, or
	 * finding the one that would notice.
	 */
	KGENOME_NUCLEO_PROC_LIST = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_PROC, KGENOME_CA_PROC_ENUM),
	/*
	 * READING FROM, AND WRITING TO, A SOCKET.
	 *
	 * `read` is `read` whether the descriptor came from `open` or from
	 * `socket`, and the vocabulary said so - one word for both. That is
	 * the wrong grain for the shape that matters most: a program that
	 * reads a FILE into executable memory is a loader, and one that
	 * reads a SOCKET into executable memory is a stager, and those are
	 * not the same finding.
	 *
	 * HOW IT IS KNOWN. Two ways, and both are the engine's rather than a
	 * reader's. Some names say it outright - recv, recvfrom, WSARecv,
	 * InternetReadFile - and for the rest it is THE EDGE: the descriptor
	 * argument links back to a step whose capability is net-open,
	 * net-accept or net-raw. That is the same link the chain already
	 * carries, read for what it means instead of only displayed.
	 *
	 * A `read` whose descriptor cannot be followed stays KGENOME_NUCLEO_READ.
	 * The absence of an edge is not evidence of a file.
	 */
	/*
	 * The words are `net-recv` and `net-send`, after the calls they
	 * come from - recvfrom and sendto. They read as `net-read` and
	 * `net-write` for a while, which named the direction twice and the
	 * act not at all.
	 */
	KGENOME_NUCLEO_NET_READ = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_NET, KGENOME_CA_NET_RECV),
	KGENOME_NUCLEO_NET_WRITE = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_NET, KGENOME_CA_NET_SEND),
	/*
	 * HTTP IS NOT A SOCKET SEND, AND FLATTENING IT ONTO ONE LOSES THE
	 * LAYER.
	 *
	 * WinHttpSendRequest and send(2) were both net-send. They are not the
	 * same act: one hands a request to a stack that will open the
	 * connection, speak the protocol and follow the redirect; the other
	 * puts bytes on a descriptor the program already owns. A rule about
	 * raw socket traffic - a bot speaking its own protocol on a port -
	 * matched every HTTP client on the machine, and a rule about HTTP
	 * could not be written at all.
	 *
	 * AND URLDownloadToFile IS NOT A CONNECT. It fetches a URL and writes
	 * it to a file, in one call: the whole of a dropper's network half.
	 * Calling it net-connect reports the least interesting thing about it.
	 * It gets its own word, http-fetch, because no pair of the others
	 * composes to it - there is no send and no recv to link.
	 */
	KGENOME_NUCLEO_HTTP_OPEN = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_NET,
				       KGENOME_CA_NET_HTTP_OPEN),
	KGENOME_NUCLEO_HTTP_CONNECT = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_NET,
					  KGENOME_CA_NET_HTTP_CONNECT),
	KGENOME_NUCLEO_HTTP_SEND = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_NET,
				       KGENOME_CA_NET_HTTP_SEND),
	KGENOME_NUCLEO_HTTP_RECV = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_NET,
				       KGENOME_CA_NET_HTTP_RECV),
	KGENOME_NUCLEO_HTTP_FETCH = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_NET,
					KGENOME_CA_NET_HTTP_FETCH),
	/*
	 * AN ANONYMOUS PIPE, AND IT IS NOT A FINDING.
	 *
	 * KGENOME_NUCLEO_PIPE says so where it is defined: every shell pipeline
	 * is one, and a word that fires on all of them says nothing. That
	 * reasoning stands and this does not contradict it.
	 *
	 * It exists because `pipe(fds)` MAKES TWO DESCRIPTORS, and the
	 * thing that matters is what is done with them: `pipe` then
	 * `dup2` onto stdout then `execve` is a shell whose output goes
	 * somewhere, which is the shape of every remote shell there is.
	 * The `dup2` can only say that if there is something to point at.
	 *
	 * So this is a step that exists to be the HEAD OF A LINK. A chain
	 * that does not use it drops it, by the same rule that drops an
	 * unused mapping, so the shell pipeline the reasoning above warns
	 * about never reaches a page.
	 */
	KGENOME_NUCLEO_PIPE_OPEN = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_PIPE, KGENOME_CA_PIPE_CREATE),
	/*
	 * MOVING A FILE OUT FROM UNDER ITS NAME.
	 *
	 * Split from KGENOME_NUCLEO_FILE_DELETE, which used to carry it. The
	 * classification was right - a dropper that renames the installer
	 * away and one that unlinks it are doing the same thing to the
	 * same file - but the WORD was not: the page said `file-delete`
	 * with `rename()` written beside it, which is the engine
	 * contradicting itself in one line.
	 *
	 * Kept apart rather than renamed, because the two are not the
	 * same to a reader: ransomware renames what it encrypted and
	 * keeps it, a wiper does not.
	 */
	KGENOME_NUCLEO_FILE_RENAME = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_FILE, KGENOME_CA_FILE_RENAME),
	/*
	 * A FILE COPIED: one call reads a file and writes another (CopyFile*, shutil.copy, php copy, fs.copyFile, File.Copy ...).
	 *
	 * Its own word (owner, 2026-12-18): it was file-write in the script tables and had no row at all in the PE table, so a dropper
	 * that copies itself beside a host exe (a DLL side-load) said nothing. The action is appended after TIMESTAMP_SET, so no other
	 * capability's value moved.
	 */
	KGENOME_NUCLEO_FILE_COPY = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_FILE, KGENOME_CA_FILE_COPY),
	/*
	 * THE LIBRARY SEARCH PATH CHANGED (SetDllDirectory, AddDllDirectory, SetDefaultDllDirectories): where the loader looks for the
	 * next library, the step a side-load takes before LoadLibrary. Not lib-load: nothing is loaded by this call (owner, 2026-12-18).
	 * The action is appended after CALL_REGISTER, so no other capability's value moved.
	 */
	KGENOME_NUCLEO_LIB_SEARCH_PATH = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_LIB, KGENOME_CA_LIB_SEARCH_PATH),
	/*
	 * THE PROGRAM'S OWN PATH (GetModuleFileName): what a self-copy asks before it copies. Not self-hide, which is the program
	 * CHANGING its name (prctl). WSAStartup has no word: it opens nothing (owner, 2026-12-18). Appended after SELF_NAME.
	 */
	KGENOME_NUCLEO_SELF_PATH = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_PROC, KGENOME_CA_PROC_SELF_PATH),
	/*
	 * A HEAP BUFFER, AND IT IS NOT A FINDING EITHER.
	 *
	 * Every C program calls malloc, so the word on its own says
	 * nothing - the same objection the list below makes to `pipe`,
	 * and it is answered the same way: this exists to be the HEAD OF
	 * A LINK and nothing else.
	 *
	 * `buf = malloc(n)` then `read(fd, buf, n)` then `write(1, buf,
	 * k)` is one buffer carrying a file's contents out, and the two
	 * transfers can only be joined if the buffer has a name. A stack
	 * buffer gets one from its frame slot - see cmap.pk - and a
	 * heap one had none at all, so the second half of every
	 * read-then-send was a step with `_` where the link should be.
	 * MEASURED on a gcc -O0 build with eight links written into the
	 * source: seven were found and this was the one missing.
	 *
	 * NOT KGENOME_NUCLEO_ALLOC, although both hand back memory. That word
	 * goes through prot_cap, which reads an argument as an mmap
	 * protection - and malloc's first argument is a SIZE, so
	 * `malloc(7)` would have been reported as `alloc-exec`. Heap
	 * memory is not executable without an mprotect, which already
	 * has its own word.
	 *
	 * Dropped by the same rule as the pipe when nothing consumes it,
	 * so a program that merely allocates never reaches a page.
	 */
	KGENOME_NUCLEO_HEAP = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_MEM, KGENOME_CA_MEM_ALLOC_HEAP),
	/*
	 * A FIELD OF AN OBJECT ANOTHER NODE PRODUCED, READ OR WRITTEN.
	 *
	 * NOT A SYSTEM ACT, which is why it took so long to admit. Every
	 * other word here names something the kernel or a library does for
	 * the program; this names the program's own arithmetic. The model
	 * excluded it on purpose - and MEASURED on two rootkits, the step
	 * that carries the meaning is always exactly this one:
	 *
	 *   prepare_creds -> commit_creds        is harmless without the
	 *                                        memset of cred+8
	 *   register_kprobe -> unregister_kprobe is pointless without the
	 *                                        read of kp+0x2d
	 *   copy_from_user -> copy_to_user       is an ioctl handler without
	 *                                        the write to dirent+0x10
	 *
	 * The engine could see all three brackets and none of the contents,
	 * so it described the shape of a rootkit and an ordinary driver
	 * identically. `mov cr0` was admitted for the same reason: evidence
	 * with no other carrier.
	 *
	 * WHICH field is in kgenome_diag_hit.attr. Without the number the word
	 * says only "touched something", which no rule can use.
	 */
	KGENOME_NUCLEO_ACTION_READ = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_MEM,
					KGENOME_CA_MEM_ACTION_READ),
	KGENOME_NUCLEO_ACTION_WRITE = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_MEM,
					 KGENOME_CA_MEM_ACTION_WRITE),
	/*
	 * WHAT A CALL DOES TO MEMORY IT WAS HANDED: copy into it (memcpy, memmove, strcpy, RtlMoveMemory), fill it (memset, bzero),
	 * give it back (free, munmap, VirtualFree, HeapFree). Owner, 2026-12-16: the word of a call is what the CALLED function does;
	 * these had no word, so an emulated run printed them as "call" and VirtualFree as mem-alloc. A release used to be spelled as
	 * its resource's word with a rel shape (VirtualFree = mem-alloc, HeapFree = mem-alloc-heap); for memory it is mem-free now,
	 * with the same rel shape. Not a finding on their own: a node no diagnose names and no link reaches is dropped (diag_hit.c).
	 */
	KGENOME_NUCLEO_MEM_COPY = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_MEM, KGENOME_CA_MEM_COPY),
	KGENOME_NUCLEO_MEM_SET = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_MEM, KGENOME_CA_MEM_SET),
	KGENOME_NUCLEO_MEM_FREE = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_MEM, KGENOME_CA_MEM_FREE),
	/*
	 * AN OPEN REGISTRY KEY, AND IT IS NOT A FINDING.
	 *
	 * The row above KGENOME_NUCLEO_REG_SET says the vocabulary takes registry
	 * WRITES only, because a program reading its own configuration is
	 * every program. That still holds and this does not contradict it:
	 * `RegOpenKeyEx` is not the read, it is where the HANDLE comes from,
	 * and `RegSetValueEx(hKey, "Run", ...)` had nothing to point at
	 * without it. The same shape as KGENOME_NUCLEO_PIPE_OPEN, answered the same
	 * way - a step that exists to be the head of a link, dropped by the
	 * prune when nothing consumes it.
	 *
	 * MEASURED over 128 unpacked PE from the corpus: RegOpenKeyExW is
	 * imported by 39 of them and RegOpenKeyExA by 15, against
	 * RegSetValueExW's own count - every one of those writes was a step
	 * with `_` where the key should be.
	 */
	KGENOME_NUCLEO_REG_OPEN = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_REG, KGENOME_CA_REG_OPEN),
	/*
	 * WHAT A SCRIPT DOES WITH DATA, which no native program has a word for.
	 *
	 * data-decode: bytes made out of other bytes by an algorithm that has no key - base64, gzip, rot13, hex, percent. The
	 * one step a webshell puts between where its code is kept and where it runs, and the reason a literal is not the code.
	 * data-eval: text run as code, now - eval, assert. What the decode is for. (create_function and the callbacks a string names are
	 * data-create and data-call, below: they were this word until they had to be told apart.)
	 * input-request: what the sender of the request chose - $_GET, $_POST, $_REQUEST, $_COOKIE, $_FILES. Named by a variable,
	 * not a call, and still the one fact a webshell is built around: somebody else decides what runs.
	 *
	 * Words, not behaviour: a diagnose joins them (a decode whose result is evaluated, a request that reaches an eval).
	 */
	KGENOME_NUCLEO_DECODE = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_DATA, KGENOME_CA_DATA_DECODE),
	KGENOME_NUCLEO_EVAL = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_DATA, KGENOME_CA_DATA_EVAL),
	KGENOME_NUCLEO_REQUEST = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_INPUT, KGENOME_CA_INPUT_REQUEST),
	/*
	 * data-create, data-call and data-load: the other ways a script makes data run, which data-eval used to stand for alone.
	 *
	 * data-eval is text run NOW: eval, assert, ExecuteGlobal, exec of a string. data-create is text that BECOMES A FUNCTION, to be
	 * called later by whatever name or handle it is given: create_function, a new Function(text), compile(), loadstring, a scriptblock
	 * built from a string, an assembly defined from bytes. data-call is a call whose CALLEE is chosen by a value and not written where
	 * it is called: call_user_func and its kin, `$f()` with $f a string, getattr(o, name)(), window[name](), Method.invoke.
	 * data-load is a CLASS, an object or a loader named by a value: `new $cls`, `$cls::make()`, `new ReflectionClass($name)`,
	 * unserialize($data) (the classes it instantiates are chosen by the data), spl_autoload_register($cb); the same act is a
	 * library's plugin routing and a backdoor's way to run a class the sender names, and the word does not say which: a diagnose does,
	 * by what reaches it. Different acts, different links: a decode that reaches an eval is a packed script; one that reaches a create
	 * is a packed script run in two steps (hoho.php builds the function and calls it by its handle); a request that reaches the
	 * CALLEE of a data-call is a backdoor that runs whatever function the sender names.
	 */
	KGENOME_NUCLEO_CREATE = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_DATA, KGENOME_CA_DATA_CREATE),
	KGENOME_NUCLEO_DYNCALL = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_DATA, KGENOME_CA_DATA_CALL),
	KGENOME_NUCLEO_DYNLOAD = KGENOME_NUCLEO_MK(KGENOME_CCTX_USER, KGENOME_CG_DATA, KGENOME_CA_DATA_LOAD),
	/*
	 * ================= AND WHAT WAS LEFT OUT, WITH WHY =================
	 *
	 * These are events too, and each was considered and rejected because
	 * the name that carries them is also the name ordinary software uses.
	 * Writing them down so the next reader does not re-derive the list:
	 *
	 *   directory enumeration   FindFirstFile, readdir, getdents - every
	 *                           archiver, backup tool and indexer. The
	 *                           PROCESS list is a different question and
	 *                           has a word; see KGENOME_NUCLEO_PROC_LIST.
	 *   file probing            access, stat, lstat - 253, 109 and 20 of
	 *                           the measured objects, and every one of
	 *                           them is "does this exist".
	 *   random numbers          CryptGenRandom, BCryptGenRandom - a key
	 *                           needs one and so does a session id.
	 *   identity                getuid, geteuid - "am I root" is asked
	 *                           by every program that can be installed.
	 *   ioctl                   267 objects, and the verb is in the
	 *                           argument. See the note below.
	 *   timing                  GetTickCount, QueryPerformanceCounter,
	 *                           rdtsc - every program that measures.
	 *   host identity           GetComputerName, GetUserName, uname,
	 *                           GetSystemInfo - every installer.
	 *   single instance         CreateMutex - every desktop application.
	 *   COM and WMI             CoCreateInstance - all of Windows.
	 *   screen drawing          BitBlt, GetDC - see KGENOME_NUCLEO_CAPTURE.
	 *   signals                 kill, sigaction - every supervisor.
	 *   anonymous pipes         pipe, pipe2 - every shell pipeline.
	 *
	 * What they have in common is that the NAME is not the evidence; the
	 * evidence would be the argument (which directory, which key, how
	 * often) or the company it keeps. Both are things this vocabulary
	 * cannot hold, so adding them would add noise and no claim.
	 */
	/* Not a count any more - the values are sparse. Kept as the end
	 * marker the enum needs and nothing indexes by it. */
	KGENOME_NUCLEO_LAST
};

const char *kgenome_nucleo_cap_name(uint16_t cap);

#endif /* KGENOME_CAPABILITY_IDS_H */

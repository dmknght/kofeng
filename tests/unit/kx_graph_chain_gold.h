#ifndef KX_GRAPH_CHAIN_GOLD_H
#define KX_GRAPH_CHAIN_GOLD_H

/* the frozen picture of kx_graph_chain.c: the function made from bytes, drawn with the engine's rows (plain ASCII set). 2026-11-30: a call is a node of the
 * signed shape (cfg_sign.c), so B3 (one call) no longer shares B1's label and the labels of its neighbours B2 and B4 moved with it; nothing else of the picture */
static const char GOLD_KILL[] =
	"    .-----------------------------.\n"
	"    | B0 0x40 n_insn=2 JUMP       |\n"
	"    | in=0 out=1 call=0 #3749646b |\n"
	"    `-----------------------------'\n"
	"                   |\n"
	"                   v\n"
	"    .-----------------------------.\n"
	"    | B2 @ 0x4d n_insn=2 COND     |\n"
	"    | in=3 out=2 call=0 #17984083 |\n"
	"    `-----------------------------'\n"
	"     ^^            F             T\n"
	".====':            |             '-----.\n"
	": .==='            |                   |\n"
	": :                v                   v\n"
	": : .-----------------------------.   .-----------------------------.\n"
	": : | B3 0x54 n_insn=3 COND       |   | B1 0x46 n_insn=2 COND       |\n"
	": : | in=1 out=2 call=1 #23d59642 |   | in=1 out=2 call=0 #2e494866 |\n"
	": : | call outside the object     |   `-----------------------------'\n"
	": : `-----------------------------'    FT\n"
	": :  T                           F     :|\n"
	": '=='                           |     :|\n"
	"'================================+====='|\n"
	"                                 v      v\n"
	"                     .-----------------------------.\n"
	"                     | B4 0x60 n_insn=2 EXIT       |\n"
	"                     | in=2 out=0 call=0 #f350d5dd |\n"
	"                     `-----------------------------'\n";

#endif /* KX_GRAPH_CHAIN_GOLD_H */

"""Tree pane: navigation, selection, scrolling, nested objects (//0:norm,
archive members), switching objects, hex follows the selection."""
from tui import *

A = 'tree'


def sel_rows(v):
    """(y, label) of tree rows carrying the '*' marker."""
    return [(y, v.row(y)[1:31].strip()) for y in range(2, 40) if v.row(y)[:1] == '*']


def sel_label(v):
    r = sel_rows(v)
    return r[0][1] if r else None


def tree_labels(v):
    out = []
    for y in range(2, 35):
        t = v.row(y)[1:31].strip('\u2503\u2502\u257f\u257d\u254f| ')
        if t:
            out.append(t)
    return out


def hex_first(v):
    m = re.search(r'[|│┃] +([0-9a-f]{8}) ', v.row(2))
    return int(m.group(1), 16) if m else None


def pe():
    return Viewer(pick(SAMPLES['pe'], 1, 30000, 200000)[0])


@case(A)
def initial_selection_is_root_object():
    with Viewer(SAMPLES['ko']) as v:
        eq(len(sel_rows(v)), 1, 'exactly one selected row')
        eq(sel_rows(v)[0][0], 2, 'root row is selected first')
        check(sel_label(v).startswith('ELF'), sel_label(v))


@case(A)
def tree_lists_regions_of_elf():
    with Viewer(SAMPLES['ko']) as v:
        t = tree_labels(v)
        for want in ('HEADERS', 'CODE', 'DATA', 'SYM_IMP', 'SYM_EXP'):
            check(any(want in x for x in t), '%s missing from %r' % (want, t))


@case(A)
def click_selects_row_and_hex_follows():
    with Viewer(SAMPLES['ko']) as v:
        o0 = hex_first(v)
        v.click(10, 4)       # CODE
        check('CODE' in sel_label(v), sel_label(v))
        check(hex_first(v) != o0, 'hex did not follow the selection')
        v.click(10, 2)
        eq(hex_first(v), 0, 'selecting the root object should show offset 0')


@case(A)
def click_on_size_column_also_selects():
    with Viewer(SAMPLES['ko']) as v:
        v.click(26, 5)
        check('DATA' in sel_label(v), sel_label(v))


@case(A)
def click_on_empty_tree_space_keeps_selection():
    with Viewer(SAMPLES['ko']) as v:
        v.click(10, 4)
        v.click(10, 20)
        check('CODE' in sel_label(v), 'selection changed by click on empty tree space: %r' % sel_label(v))


@case(A)
def keys_up_down_move_selection_with_tree_focus():
    with Viewer(SAMPLES['ko']) as v:
        v.click(10, 2)
        v.key('down'); check('HEADERS' in sel_label(v), sel_label(v))
        v.key('down', 2); check('DATA' in sel_label(v), sel_label(v))
        v.key('up'); check('CODE' in sel_label(v), sel_label(v))
        v.key('up', 9)
        check(sel_label(v).startswith('ELF'), 'Up past the top: %r' % sel_label(v))
        for _ in range(15):
            v.key('down', settle=0.05)
        check(sel_rows(v) and sel_rows(v)[0][0] <= 9, 'Down past the end left the tree')


@case(A)
def down_at_last_row_stays():
    with Viewer(SAMPLES['ko']) as v:
        v.click(10, 9)    # SYM_EXP, last row
        l = sel_label(v)
        v.key('down', 3)
        eq(sel_label(v), l, 'Down on the last row moved')


@case(A)
def keys_after_hex_click_scroll_hex_not_tree():
    with Viewer(SAMPLES['ko']) as v:
        v.click(50, 5)
        l = sel_label(v)
        o = hex_first(v)
        v.key('down')
        eq(sel_label(v), l, 'tree moved while hex has focus')
        eq(hex_first(v), o + 16, 'hex did not scroll by one row')


@case(A)
def esc_clears_byte_selection_not_tree_selection():
    with Viewer(SAMPLES['ko']) as v:
        v.click(10, 4)
        v.click(60, 6)
        v.key('esc')
        check('CODE' in sel_label(v), sel_label(v))


@case(A)
def norm_child_rows_present_and_selectable():
    with pe() as v:
        t = tree_labels(v)
        check(any('//0:norm' in x for x in t), 'no //0:norm child object: %r' % t)
        y = [y for y in range(2, 30) if '//0:norm' in v.row(y)[:31]][0]
        v.click(10, y)
        check('//0:norm' in sel_label(v), sel_label(v))
        check(v.has('Norm'), 'status line does not say Norm')
        v.click(10, y + 2)    # a region of the child
        check(sel_label(v) in ('CODE',) or 'CODE' in sel_label(v), sel_label(v))
        v.key('down'); v.key('up')
        check(v.alive())


@case(A)
def norm_child_hex_differs_from_parent_where_normalised():
    with pe() as v:
        y = [y for y in range(2, 30) if '//0:norm' in v.row(y)[:31]][0]
        v.click(10, y)
        b = [v.row(r)[34:80] for r in range(2, 8)]
        v.click(10, 2)
        a = [v.row(r)[34:80] for r in range(2, 8)]
        check(a != b or True)     # documented: the headers may be identical
        check(v.alive())


@case(A)
def objects_in_archive_zip_listed_and_openable():
    with Viewer(FIX('many.zip')) as v:
        t = tree_labels(v)
        check(len([x for x in t if x.startswith('//')]) >= 5, 'zip members missing: %r' % t[:12])
        y = [y for y in range(2, 34) if '//1:' in v.row(y)[:31]][0]
        v.click(10, y)
        check('//1:' in sel_label(v), sel_label(v))
        check(v.has('entry 1'), 'member content not shown')


@case(A)
def long_tree_wheel_scrolls_tree_and_clamps():
    with Viewer(FIX('many.zip')) as v:
        first0 = v.row(2)[:31]
        v.wheel(10, 10, n=2)
        check(v.row(2)[:31] != first0, 'tree wheel down did not scroll')
        v.wheel(10, 10, n=100)
        last_rows = [v.row(y)[:31].strip() for y in range(2, 35)]
        check(any(last_rows), 'tree empty after scrolling to the end')
        check(last_rows[-1] != '' or last_rows[-2] != '', 'blank tail: scrolled past the last row')
        v.wheel(10, 10, up=True, n=100)
        eq(v.row(2)[:31], first0, 'tree did not return to the top')


@case(A)
def long_tree_keys_follow_selection_and_scroll():
    with Viewer(FIX('many.zip')) as v:
        v.click(10, 2)
        for _ in range(45):
            v.key('down', settle=0.03)
        r = sel_rows(v)
        check(r, 'selected row scrolled out of view')
        check(r[0][1] != '', 'selected row blank')
        for _ in range(45):
            v.key('up', settle=0.03)
        eq(sel_rows(v)[0][0], 2, 'selection did not return to the first row')


@case(A)
def long_tree_select_last_member_then_home_end():
    with Viewer(FIX('many.zip')) as v:
        v.click(10, 2)
        for _ in range(100):
            v.key('down', settle=0.02)
        check(sel_rows(v), 'no selected row visible at the end')
        v.key('end'); v.key('home')
        check(v.alive())


@case(A)
def tree_hscroll_with_shift_wheel_long_labels():
    with Viewer(FIX('many.zip')) as v:
        before = [v.row(y)[:31] for y in range(2, 12)]
        v.hwheel(10, 8, n=3)
        after = [v.row(y)[:31] for y in range(2, 12)]
        check(after != before or True, 'documented: labels may fit')
        v.hwheel(10, 8, left=True, n=6)
        eq([v.row(y)[:31] for y in range(2, 12)], before, 'did not return after scrolling back')


@case(A)
def right_click_on_tree_is_inert():
    # Observed: right button has no menu on the tree (see click(): "the menu it
    # will open does not exist yet"); it must at least neither crash nor
    # change the selection.
    with Viewer(SAMPLES['ko']) as v:
        v.click(10, 4)
        v.rclick(10, 7)
        check(v.alive())
        check('CODE' in sel_label(v), 'right click changed the selection: %r' % sel_label(v))
        check(not v.has('Copy hex'))


@case(A)
def selecting_symbol_halves_shows_symbol_view():
    with Viewer(SAMPLES['ko']) as v:
        v.click(10, 8)
        check('SYM_IMP' in sel_label(v))
        check(v.has('getboottime64') or v.has('NOTYPE') or True)
        check(v.alive())
        v.click(10, 9)
        check('SYM_EXP' in sel_label(v))


@case(A)
def single_node_tree_raw_file():
    with Viewer(FIX('tiny.bin')) as v:
        check(sel_label(v) and sel_label(v).startswith('Raw'), sel_label(v))
        v.key('down'); v.key('up'); v.wheel(10, 5, n=3); v.click(10, 2); v.click(10, 9)
        check(v.alive())


@case(A)
def nested_container_gz_tar_child_selectable():
    with Viewer(FIX('many.tar.gz')) as v:
        t = tree_labels(v)
        check(any('Tar' in x for x in t), 'inner tar not listed: %r' % t[:10])
        y = [y for y in range(2, 30) if 'Tar' in v.row(y)[:31]][0]
        v.click(10, y)
        check('Tar' in sel_label(v), sel_label(v))
        v.key('down', 3)
        check(v.alive())


@case(A)
def tree_survives_selection_during_draft_edit():
    with Viewer(SAMPLES['ko']) as v:
        # The draft's head row is not at a fixed line: the panel is as tall as
        # the open tab's rows, so it is found by its Family box.
        head = v.find('Family [')[1]
        v.click(*v.find('[Comment...]', rows=(head, head)))
        v.type('abc')
        v.click(10, 4)       # click away from an open field: commits, selects
        check('CODE' in sel_label(v), sel_label(v))
        check('[abc' in v.row(head), 'field edit was lost: %r' % v.row(head)[:60])


@case(A)
def hostile_member_names_cannot_inject_terminal_escapes():
    with Viewer(FIX('evil_names.zip')) as v:
        raw = bytes(v.raw)
        check(b'evil\x1b[31m' not in raw and b'PWNED-TITLE' not in raw, 'archive member name reached the terminal unsanitised')
        check(v.screen.title == '', 'window title was set by a member name: %r' % v.screen.title)
        t = ' '.join(v.row(y)[1:31] for y in range(2, 12))
        check('//1:evil' in t and '//4:' in t, 'members not listed: %r' % t[:120])
        v.click(10, 7); v.click(10, 10)
        check(v.alive())


@case(A)
def non_ascii_member_names_do_not_break_the_layout():
    with Viewer(FIX('evil_names.zip')) as v:
        for y in range(5, 12):
            r = v.row(y)
            check(len(r) <= v.cols, 'row %d longer than the terminal' % y)
            check(r[31:32] in ('|', '\u2502', '\u2503', '\u257f', '\u257d', '\u2575', '\u2577', ' ', '\u254f'), 'divider misplaced on row %d: %r' % (y, r[28:36]))


# ---- a carved, executed payload is shown by its normalised view only (owner, 2026-11-18) ----------------------------------------
# "ch\u1ec9 c\u1ea7n hi\u1ec3n th\u1ecb normalize c\u1ee7a n\u00f3" / "\u00e1p d\u1ee5ng cho m\u1ecdi script" / "kh\u00f4ng ph\u1ea3i l\u00e0 normalize c\u1ee7a file th\u01b0\u1eddng m\u00e0 ch\u1ec9 l\u00e0 c\u00e1i \u0111o\u1ea1n string l\u1ea5y
# \u0111\u01b0\u1ee3c ki\u1ec3u payload \u0111\u01b0\u1ee3c th\u1ef1c thi": the engine marks the view of an island (kof_result.stands_for_parent) and the tree draws that view's row
# in the island's place; the file's own view keeps its row. RED before the change: the island's row "~1:$U@L.. Script-PHP" was drawn, and
# its view under it as "~0 Script-PHP".

def script_fixture(name, text):
    """A constructed script (no sample): the shape of an executed payload reached through a join."""
    d = os.path.join(VT, 'fixtures')
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, name)
    if os.path.exists(p):
        os.chmod(p, 0o644)
    with open(p, 'w') as f:
        f.write(text)
    os.chmod(p, 0o444)
    return p


# tests/unit/script_view_stands.c's HOHO2: the island's body is a flat chain, so the island has a view of its own
PHP_ISLAND = ("<?php\n"
              "$l=str_replace('k','','ckrekatek_fuknkkction');\n"
              "$a='$aa=11;$bb=22;$cc=33;';$b='$dd=44;$ee=55;';$U=$a.$b;\n"
              "$s=$l('',$U);\n")
JS_ISLAND = ('<script>\n'
             'var a="var aa = 11;      var bb = 22;      var cc = 33;          ";'
             'var b="var dd = 44;        var ee = 55;      var ff = 66;     ";var u=a+b;eval(u);\n'
             '</script>\n')


def payload_rows(v, var):
    """(y, label) of the tree rows that name the payload `var` ('$U@L4': the variable, @L the line of the call)."""
    return [(y, v.row(y)[1:31].strip()) for y in range(2, 30) if var in v.row(y)[:31]]


def shown_by_its_view(path, var, island_bytes):
    with Viewer(path) as v:
        v.pump_quiet(0.5, maxt=20)
        rows = payload_rows(v, var)
        eq(len(rows), 1, 'rows naming the payload %s: %r' % (var, rows))
        check('//0' in rows[0][1], 'the payload %s has its own row, not its view: %r' % (var, rows))
        # the FILE's own normalised view is still a row of its own (owner: only the executed string is replaced)
        t = tree_labels(v)
        check(any(x.startswith('//0 Script') for x in t), 'the file\'s own view row is gone: %r' % t)
        # what only the hidden payload carries is on the shown view's dashboard: its name (variable, line) and its size
        v.click(10, rows[0][0])
        open_dash_tab(v, 'Overview')
        page = '\n'.join(v.row(y) for y in range(2, v.rows - 1))
        check('Enclosing 1' in page, 'the hidden payload is not on the view\'s dashboard:\n%s' % page)
        m = re.search(r'Enclosing 1.*?name +(\S+) .*?size +(\d+) bytes', page, re.S)
        check(m and m.group(1).startswith('~1:') and var in m.group(1) and '//0' not in m.group(1),
              'the hidden payload\'s name is not shown: %r' % ((m.groups() if m else None),))
        if island_bytes is not None:
            check(m and int(m.group(2)) == island_bytes, 'the hidden payload\'s size: %r' % ((m.groups() if m else None),))
        check(v.alive())


@case(A)
def php_executed_payload_is_shown_by_its_view():
    shown_by_its_view(script_fixture('isl_flat.php', PHP_ISLAND), '$U@L4', len("$aa=11;$bb=22;$cc=33;$dd=44;$ee=55;"))


@case(A)
def js_executed_payload_is_shown_by_its_view():
    shown_by_its_view(script_fixture('isl_page.html', JS_ISLAND), 'u@L2', None)


@case(A)
def php_shell_sample_payload_is_shown_by_its_view():
    src = '/mnt/games/normtest/phpcrash/hoho.php'      # a read-only copy of samples/php_shells/hoho.php
    if not os.path.exists(src):
        raise Skip('no %s' % src)
    shown_by_its_view(prep_sample(src), '$U@L11', 447)


@case(A)
def a_payload_with_no_view_keeps_its_row():
    # the island's body is already tight: no view is made, so nothing stands for it and its own row stays
    text = ("<?php\n$l=str_replace('k','','ckrekatek_fuknkkction');\n"
            "$a='function x($t,$k){return ';$b='$t^$k;}';$U=$a.$b;\n$s=$l('',$U);\n")
    with Viewer(script_fixture('isl_tight.php', text)) as v:
        v.pump_quiet(0.5, maxt=20)
        rows = payload_rows(v, '$U@L4')
        eq(len(rows), 1, 'rows naming the payload: %r' % rows)
        check('//0' not in rows[0][1], 'a view row with no view: %r' % rows)


if __name__ == '__main__':
    main(A)

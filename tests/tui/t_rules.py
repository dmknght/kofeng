"""Matchers, thresholds, Similarity measures, Conditions, Diagnose table."""
from tui import *
from dl import *

A = 'rules'


def ko(rows=70):
    v = Viewer(SAMPLES['ko'], rows=rows, cols=200)
    enlarge(v, 10)
    fold_mutation(v)
    return v


def lines(v):
    return [v.row(y) for y in panel(v)]


def txt(v):
    return '\n'.join(lines(v))


def thresholds(v):
    return re.findall(r'Threshold: [<>=!]+ \[?\s*(\d+)\s*\]?%?', txt(v))


# ------------------------------------------------------------------- matchers
@case(A)
def matcher_menu_kinds():
    """[+ Matcher] adds a string matcher at once (owner 2026-11-25): no kind menu, find_at is the matcher's [+ Offset]."""
    with ko() as v:
        add_string(v, 'GCC')
        p = prow(v, '[+ Matcher]')
        v.click(*p)
        rows = matcher_rows(v)
        check(rows, 'no matcher row after [+ Matcher]')
        y = rows[-1][1] + 1
        check('Find any' in v.row(y) and '[+ Offset]' in v.row(y), 'second row: %r' % v.row(y)[:70])
        check(not v.has('find_at (offset)') and not v.has('find_similar'), 'a kind menu is drawn')


@case(A)
def add_find_str_matcher_row_and_remove_button():
    with ko() as v:
        add_string(v, 'GCC')
        add_matcher(v, 'find_str')
        y = [y for k, y in matcher_rows(v) if k == 1]
        check(y, 'matcher row missing: %r' % [l[:60] for l in lines(v)][-9:])
        y = y[0]
        check('[+]' in v.row(y) and '[comment...]' in v.row(y), v.row(y)[:70])
        check('Find any' in v.row(y + 1), v.row(y + 1)[:70])
        x = v.row(y).rindex('[x]') + 1
        v.click(x, y)
        check(not matcher_rows(v), 'matcher not removed by [x]')


@case(A)
def marker_popup_adds_marker_and_scopes_matcher_region():
    with ko() as v:
        add_string(v, 'GCC: (Debian')
        add_matcher(v, 'find_str')
        matcher_add_string(v, 1, 1)
        y = matcher_rows(v)[0][1]
        check(re.search(r'Region: \S+\s+1 \[\+\]', v.row(y)), 'marker not attached: %r' % v.row(y)[:70])
        check('WHOLE-FILE' in txt(v), 'matcher/region not scoped to WHOLE-FILE')
        check('Find any' in v.row(y + 1) and ' of ' not in v.row(y + 1), 'mode row: %r' % v.row(y + 1)[:70])


@case(A)
def marker_popup_esc_leaves_matcher_empty():
    with ko() as v:
        add_string(v, 'GCC')
        add_matcher(v, 'find_str')
        y = matcher_rows(v)[0][1]
        v.click(v.row(y).index('[+]') + 1, y)
        v.esc()
        check(re.search(r'Region: \S+\s+\[\+\]', v.row(matcher_rows(v)[0][1])), 'a string was attached')


@case(A)
def two_markers_one_matcher_threshold_counts():
    with ko() as v:
        add_string(v, 'GCC: (Debian')
        add_string(v, 'GNU')
        add_matcher(v, 'find_str')
        matcher_add_string(v, 1, 1)
        matcher_add_string(v, 1, 2)
        y = matcher_rows(v)[0][1]
        check(re.search(r'1, 2 \[\+\]', v.row(y)), 'two strings: %r' % v.row(y)[:70])
        check(' of ' not in v.row(y + 1), 'an "of N" is drawn: %r' % v.row(y + 1)[:70])


@case(A)
def matcher_comment_field_on_find_str():
    with ko() as v:
        add_string(v, 'GCC')
        add_matcher(v, 'find_str')
        y = matcher_rows(v)[0][1]
        x = v.row(y).index('[comment...]') + 4
        v.click(x, y)
        v.type('my note'); v.key('enter')
        check('[my note' in v.row(y), v.row(y)[:70])


# ------------------------------------------------------------------ conditions
@case(A)
def condition_add_and_default_fields():
    with ko() as v:
        add_string(v, 'GCC')
        add_matcher(v, 'find_str')
        click_in_panel(v, '[+ Condition]')
        t = txt(v)
        check('Matchers: None' in t and 'Tag: none' in t and 'choose one' not in t, t[-250:])
        check('Variant:' not in t and 'Verdict' not in t, 'the old columns are drawn: %r' % t[-250:])


@case(A)
def condition_matcher_popup_adds_reference():
    with ko() as v:
        add_string(v, 'GCC')
        add_matcher(v, 'find_str')
        click_in_panel(v, '[+ Condition]')
        y = [y for y in panel(v) if 'Matchers: None' in v.row(y)][0]
        v.click(v.row(y).index('[+ Matcher]') + 3, y)
        p = v.find('find_str', rows=(y, y + 5))
        check(p, 'condition has no matcher to pick')
        v.click(*p)
        check('Matchers: M1' in txt(v), 'matcher not referenced: %r' % txt(v)[-200:])   # the leaf name M1 (2026-11-26), was `1`


# ---------------------------------------------------------------------- diagnose
def dia(rows=70):
    """A module two diagnoses match (the test database's kmod_give_root and kmod_commit_only),
    on the Graphs tab. Needs `make test-sigs`."""
    v = Viewer(FIX('giveroot.ko'), rows=rows, cols=200, db='build/test/databases-sigs', copy=False)
    enlarge(v, 8)
    open_tab(v, 'Graphs')
    return v


@case(A)
def diagnose_panel_has_generate_and_discard_and_no_save_buttons():
    with dia() as v:
        r = v.row(head_row(v))
        check('[ Save ]' in r and '[ Discard' in r, r[-60:])
        check('[ Generate ]' not in r and '[ Save As ]' not in r, r[-60:])


@case(A)
def hcrk_graphs_tab_shows_no_diagnose_table():
    p = pick(SCRATCH + '/hcrk', 1, 2000, 2000000)[0]
    with Viewer(p, rows=70, cols=200) as v:
        enlarge(v, 8)
        open_tab(v, 'Graphs')
        check('Diagnoses' not in txt(v), 'the Graphs tab shows the old diagnose table on the hcrk sample')
        check(v.alive())


if __name__ == '__main__':
    main(A)

"""The Conditions panel (owner, 2026-11-27, "Ừ được"): one [+ Add] per condition, a structure that is drawn and never typed, Not on the
leaf, groups that close themselves, sub conditions, and a verdict row per condition.

"nút + matcher đổi tên sẽ gồm các menu là Pattern matchers, Mutation blocks, Lineage (lineage add sau, để đấy không hiện), File metadata,
Sub group, Sub condition"; "Cái menu Add ở dưới (mutation block và file metdata) bỏ"; "Bỏ cái expression gõ tay"; "click lên toán tử thì
đổi thành not ... menu khi click lên pattern hay là block hash trong condition dùng chung menu đưa ra logical này"; "Riêng giữa sub
condition thì tự xổ ra 1a or 1b"; "sub condition luôn dùng số kiểu 1.1 1.2"; "thay Type và Tag bằng Chọn Family và variant từ menu. Bỏ cái
global family và variant và comment trước gate".

Pinned, by the mouse only:
  * the Conditions bar carries its title only, the header row has no Family / Variant / Comment, the Gate bar stays;
  * a condition's [+ Add] opens Pattern matchers, Mutation blocks, File metadata, Anomalies, Sub group, Sub condition in that order (no
    Lineage, no Close group outside a group), and there is no other [+ Add] in the section;
  * Pattern matchers lists the string matchers the draft has and the strings no matcher uses, in one list;
  * the owner's group example: M1, Sub group twice, M2, Close group, M3 -> "M1 and ((M2) and M3 [+ Add])";
  * a leaf's menu says Not, for the first leaf as for a middle one, and a press on a join changes that join only;
  * Sub condition makes 1.1, then "or 1.2", whose join is pressed like any;
  * the verdict row is Family / Variant / Tag, each a list; the comment is a box of its own on the condition's row.
RED on addmenu2's viewer: the condition has [+ Matcher] and a Type cell, the header holds Family / Variant / Comment, there is no group or
sub condition verb, and a leaf's menu says "Invert M1 to !M1"."""
from tui import *
from dl import *

A = 'addmenu'


def ko(rows=75, cols=200, grow=10):
    v = ko_cat(rows=rows, cols=cols)
    enlarge(v, grow)
    fold_mutation(v)
    return v


def txt(v):
    return '\n'.join(v.row(y) for y in panel(v))


def cond_text(v, n=1):
    y = cond_first_row(v, n)
    check(y, 'condition %d not drawn: %r' % (n, txt(v)[-500:]))
    return re.sub(r'\s+', ' ', v.row(y).split('Matchers:', 1)[1].split('[Comment')[0]).strip()


def add_menu_rows(v, n=1):
    """Press condition n's [+ Add]; the rows of the menu that opened, as [(label, x, y)] in screen order."""
    y = cond_first_row(v, n)
    x0 = v.row(y).index('[+ Add]')
    v.click(x0 + 3, y)
    out = []
    for yy in range(max(1, y - 16), min(v.rows, y + 16)):
        for m in re.finditer(r'(?<!\+ )(Pattern matchers|Mutation blocks|Lineage|File metadata|Anomalies|Sub group|Close group|Sub condition)\b',
                             v.row(yy)):
            if m.start() >= x0 - 2:
                out.append((m.group(1), m.start() + 1, yy))
    return out


def leaf_menu(v, name, n=1):
    """Press leaf `name` on condition n's row; returns the screen rows of the menu (text)."""
    y = cond_first_row(v, n)
    m = re.search(r'!*\b%s\b' % name, v.row(y).split('Matchers:', 1)[1])
    check(m, '%s not on condition %d: %r' % (name, n, v.row(y)))
    v.click(v.row(y).index('Matchers:') + len('Matchers:') + m.start() + 2, y)
    return [v.row(yy) for yy in range(max(1, y - 6), min(v.rows, y + 6))]


def take(v, label, y0=1, x0=0):
    p = find_right_of(v, label, x0, max(y0, 1), span=30)
    check(p, '%r not offered' % label)
    v.click(p[0] + 1, p[1])


def three_strings(v):
    for s in ('GCC', 'GNU', 'Linux'):
        add_string(v, s)
    click_in_panel(v, '[+ Condition]')


@case(A)
def bar_has_its_title_and_the_header_no_family_variant_or_comment():
    with ko() as v:
        click_in_panel(v, '[+ Condition]')
        c = prow_scroll(v, ' Conditions')
        check(v.row(c[1]).strip() == 'Conditions', 'the Conditions bar carries more than its title: %r' % v.row(c[1]))
        h = head(v)
        check('Family' not in h and 'Variant' not in h and 'Comment' not in h and '[ Save ]' in h, 'the header row: %r' % h)
        check(prow(v, ' Gate'), 'the Gate bar went')
        t = txt(v)
        check(t.count('[+ Add]') == 1 and 'Type:' not in t, 'one [+ Add], the condition\'s, and no Type cell: %r' % t[-500:])
        check(re.search(r'Family: \?\s+Variant: \?\s+Tag: none', t), 'no verdict row: %r' % t[-400:])


@case(A)
def add_lists_the_kinds_in_the_owners_order_and_no_lineage():
    with ko() as v:
        add_string(v, 'GCC')
        click_in_panel(v, '[+ Condition]')
        names = [r[0] for r in add_menu_rows(v)]
        want = [n for n in ('Pattern matchers', 'Mutation blocks', 'File metadata', 'Anomalies', 'Sub group', 'Sub condition') if n in names]
        check(names == want and 'Pattern matchers' in names and 'Sub group' in names and 'Sub condition' in names,
              'the menu: %r' % names)
        check('Lineage' not in names and 'Close group' not in names, 'Lineage or Close group drawn: %r' % names)
        v.esc()


@case(A)
def pattern_matchers_lists_leaves_and_new_strings_in_one_list():
    with ko() as v:
        add_string(v, 'GCC')
        add_string(v, 'GNU')
        click_in_panel(v, '[+ Condition]')
        cond_add(v, 'Pattern matchers', '1  str')
        check(cond_text(v) == 'M1 [+ Add]', 'condition 1: %r' % cond_text(v))
        click_in_panel(v, '[+ Condition]')
        y = cond_first_row(v, 2)
        add_menu_rows(v, 2)
        take(v, 'Pattern matchers', max(1, y - 14))
        check(v.find('M1  find_str') and v.find('2  str'), 'the list does not hold the leaf M1 and the new string 2')
        take(v, 'M1  find_str', max(1, y - 14))
        check(cond_text(v, 2) == 'M1 [+ Add]', 'condition 2: %r' % cond_text(v, 2))


@case(A)
def the_owners_group_example_closes_itself():
    with ko() as v:
        three_strings(v)
        cond_add(v, 'Pattern matchers', '1  str')
        cond_add(v, 'Sub group')
        cond_add(v, 'Sub group')
        check(cond_text(v) == 'M1 and (([+ Add]))', 'after two groups: %r' % cond_text(v))
        names = [r[0] for r in add_menu_rows(v)]
        check('Close group' in names, 'no Close group inside a group: %r' % names)
        v.esc()
        cond_add(v, 'Pattern matchers', '2  str')
        check(cond_text(v) == 'M1 and ((M2 [+ Add]))', 'after M2: %r' % cond_text(v))
        cond_add(v, 'Close group')
        check(cond_text(v) == 'M1 and ((M2) [+ Add])', 'after Close group: %r' % cond_text(v))
        cond_add(v, 'Pattern matchers', '3  str')
        check(cond_text(v) == 'M1 and ((M2) and M3 [+ Add])', 'after M3: %r' % cond_text(v))
        cond_add(v, 'Close group')
        check(cond_text(v) == 'M1 and ((M2) and M3) [+ Add]', 'closed at the last depth: %r' % cond_text(v))
        names = [r[0] for r in add_menu_rows(v)]
        check('Close group' not in names, 'Close group offered outside every group: %r' % names)
        v.esc()


@case(A)
def not_is_the_leafs_and_a_join_press_changes_one_join():
    with ko() as v:
        three_strings(v)
        for s in ('1  str', '2  str', '3  str'):
            cond_add(v, 'Pattern matchers', s)
        check(cond_text(v) == 'M1 and M2 and M3 [+ Add]', 'built: %r' % cond_text(v))
        rows = leaf_menu(v, 'M1')
        check(any('Not' in r for r in rows) and not any('Invert' in r for r in rows), 'the leaf menu: %r' % rows)
        take(v, 'Not', cond_first_row(v) - 8)
        check(cond_text(v) == '!M1 and M2 and M3 [+ Add]', 'the first leaf is not negated: %r' % cond_text(v))
        leaf_menu(v, 'M2')
        take(v, 'Not', cond_first_row(v) - 8)
        check(cond_text(v) == '!M1 and !M2 and M3 [+ Add]', 'the middle leaf: %r' % cond_text(v))
        leaf_menu(v, 'M1')
        take(v, 'Not', cond_first_row(v) - 8)
        check(cond_text(v) == 'M1 and !M2 and M3 [+ Add]', 'Not twice is none: %r' % cond_text(v))
        y = cond_first_row(v)
        row = v.row(y)
        second = [m.start() for m in re.finditer(r'\band\b', row)][1]
        v.click(second + 2, y)
        check(cond_text(v) == 'M1 and !M2 or M3 [+ Add]', 'the second join only: %r' % cond_text(v))


@case(A)
def sub_conditions_are_numbered_with_a_dot_and_joined_by_or():
    with ko() as v:
        three_strings(v)
        cond_add(v, 'Pattern matchers', '1  str')
        cond_add(v, 'Sub condition')
        t = txt(v)
        check(re.search(r'\n\s+1\.1\s+Matchers: \[\+ Add\]', t), 'no 1.1 row: %r' % t[-500:])
        y1 = [y for y in panel(v) if re.match(r'\s+1\.1\s+Matchers:', v.row(y))][0]
        v.click(v.row(y1).index('[+ Add]') + 3, y1)
        take(v, 'Pattern matchers', max(1, y1 - 14))
        take(v, '2  str', max(1, y1 - 14))
        check('M2' in v.row(y1), '1.1 did not take M2: %r' % v.row(y1))
        cond_add(v, 'Sub condition')            # from condition 1: its second sub condition
        t = txt(v)
        m = re.search(r'\n\s+or\s+1\.2\s+Matchers:', t)
        check(m, 'no "or 1.2" row: %r' % t[-600:])
        y2 = [y for y in panel(v) if re.match(r'\s+or\s+1\.2\s+Matchers:', v.row(y))][0]
        v.click(v.row(y2).index('or') + 1, y2)
        check(re.match(r'\s+and\s+1\.2\s+Matchers:', v.row(y2)), 'the join of 1.2 did not turn: %r' % v.row(y2))
        # the verdict row is the parent's, under its sub conditions
        yv = [y for y in panel(v) if 'Family:' in v.row(y)][0]
        check(yv > y2, 'the verdict row is not under the sub conditions')


@case(A)
def verdict_row_is_family_variant_tag_from_lists_and_the_comment_a_box():
    with ko() as v:
        add_syndromes(v, 'flood')
        click_in_panel(v, '[+ Condition]')
        set_family(v, 'Mirai')
        r = verdict_row(v)
        check(re.search(r'Family: Mirai\s+Variant: \?', r), 'two variants: none is taken: %r' % r)
        y = open_unit_cell(v, 'Variant:', 0)
        rows = unit_list(v, y)
        check(any('Mirai_A' in x for x in rows) and any('Mirai_B' in x for x in rows) and not any('Zeus' in x for x in rows),
              'the variant list is not the family\'s: %r' % rows)
        pick_near(v, y, 'Mirai_B')
        pick_tag(v, 'flood')
        r = verdict_row(v)
        check(re.search(r'Family: Mirai\s+Variant: B\s+Tag: flood', r), 'the verdict row: %r' % r)
        set_family(v, 'Zeus')                   # another family: the variant goes, its only variant is taken
        check(re.search(r'Family: Zeus\s+Variant: A', verdict_row(v)), 'Zeus: %r' % verdict_row(v))
        y = cond_first_row(v)
        v.click(v.row(y).index('[Comment') + 3, y)
        v.type('seen on honeypots')
        v.key('enter')
        check('seen on honeypots' in v.row(cond_first_row(v)), 'the comment box: %r' % v.row(cond_first_row(v)))


@case(A)
def mutation_blocks_lists_the_ticked_blocks_and_joins_h1():
    with Viewer(SAMPLES['ko'], rows=75, cols=200) as v:
        enlarge(v, 16)
        open_tab(v, 'Blocks')
        h = tick_blocks(v, 1)[0]
        fold_mutation(v)
        click_in_panel(v, '[+ Condition]')
        cond_add(v, 'Mutation blocks', 'H1  ')
        check(cond_text(v) == 'H1 [+ Add]', 'H1 not joined: %r' % cond_text(v))


@case(A)
def file_metadata_makes_a_fact_leaf():
    with ko() as v:
        click_in_panel(v, '[+ Condition]')
        cond_add(v, 'File metadata', 'File format')
        check(cond_text(v) == 'F1 [+ Add]', 'F1 not joined: %r' % cond_text(v))
        # (owner, 2026-11-27: a leaf is its token only; it had a row "F1  File format  ELF  [x]" under the conditions)
        check(not re.search(r'\n\s+F1\s+File format', txt(v)), 'an F1 leaf row is drawn: %r' % txt(v)[-400:])


if __name__ == '__main__':
    main(A)

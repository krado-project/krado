#!/usr/bin/env python3
"""P2F encoder: Poseidon1/KoalaBear (w24, x^3) as LaBRADOR relations over R_q = Z_q[X]/(X^256+1).

Pure Python, no LaZer. Builds witness polys + constraints for k chained permutations,
checks every constraint over Z[X]/(X^256+1) and mod q, checks the soundness bounds from the
PROVEN norms (README: soundness), checks the evaluated outputs against poseidon_ref, prints counts.

A field value v is a short poly V with V(2) = v mod p, f(X) = X^31 - X^24 + 1 (f(2) = p).
Reduction of y = sum_t a_t v_t + c mod p (one linear R_q constraint):
    sum_t A_t V_t + C - B_y - f Q - (X-2) D = 0
cube modes: 'lazy'   W = B*B, Z = W*B (2 quad), Z used unreduced by the next linear layer;
            'reduce' W = B*B, <W,B> - B_z - f Q - (X-2) D = 0 (2 quad).
"""
import argparse, array, json, math, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import poseidon_ref as PR

NDEG = 256
Q38 = 2**38 - 107
P = 2**31 - 2**24 + 1
F_POLY = {0: 1, 24: -1, 31: 1}
XM2 = {0: -2, 1: 1}
JL_INF_SLACK = 9.75 / 0.49          # proofsystem.h: approx norm slack (ensured = slack^2 * declared)
REQ_APPROX = 2**64 - 1               # proven l2^2 bound requested for every approx vector (capped like labrados.py)


# ---------- integer polynomial helpers (dense lists, any sign) ----------
def pack(a, k=64):
    v = 0
    for i in range(len(a) - 1, -1, -1):
        v = (v << k) + a[i]
    return v


def unpack(v, n, k=64):
    off = pack([1 << (k - 1)] * n, k)
    b = (v + off).to_bytes(n * k // 8, 'little')
    s = k // 8
    h = 1 << (k - 1)
    return [int.from_bytes(b[i * s:(i + 1) * s], 'little') - h for i in range(n)]


def pmul(a, b):
    """plain product over Z (coefficients must stay < 2^62)"""
    if not a or not b:
        return []
    n = len(a) + len(b) - 1
    return unpack(pack(a) * pack(b), n)


def padd(acc, a, s=1):
    if len(acc) < len(a):
        acc.extend([0] * (len(a) - len(acc)))
    for i, x in enumerate(a):
        if x:
            acc[i] += s * x
    return acc


def negacyclic(c):
    r = [0] * NDEG
    for i, x in enumerate(c):
        if i // NDEG % 2:
            r[i % NDEG] -= x
        else:
            r[i % NDEG] += x
    return r


def dense(d):
    if isinstance(d, list):
        return d
    if not d:
        return []
    out = [0] * (max(d) + 1)
    for i, x in d.items():
        out[i] = x
    return out


def bits(v):
    return [(v >> i) & 1 for i in range(max(v.bit_length(), 1))]


def ev2(a):
    return sum(x << i for i, x in enumerate(a))


def div_xm2(n):
    """exact division of n(X) by (X-2) over Z[X] (requires n(2) = 0)"""
    assert ev2(n) == 0
    m = len(n) - 1
    d = [0] * max(m, 1)
    if m <= 0:
        return [0]
    d[m - 1] = n[m]
    for j in range(m - 1, 0, -1):
        d[j - 1] = n[j] + 2 * d[j]
    assert n[0] == -2 * d[0]
    return d


def l2(a):
    return math.sqrt(sum(x * x for x in a))


# worst-case (all-ones B, degree bound 30) atoms: max coefficient, max l2
_ONES = [1] * 31
_W1 = pmul(_ONES, _ONES)
_Z1 = pmul(_W1, _ONES)
MC = {'bin': 1, 'W': max(_W1), 'Z': max(_Z1)}
L2MAX = {'W': l2(_W1), 'Z': l2(_Z1)}
NSQ = {'W': sum(v * v for v in _W1), 'Z': sum(v * v for v in _Z1)}
DCH_MAXNORMSQ = 688508503          # labrados: PS_Q/(JL_INF_SLACK^2+3) at LOGQ 38 (build box value)
GROUP_MAX = 4096                     # approx atoms per requested-norm group (unify_req)
DB, DSPLIT_AT = 11, 2**13           # D limb split (int16 witness coefficients, DCH_MAXNORMSQ ~ 6.9e8)
VMAX = {'bin': 2**31 - 1, 'W': (2**31 - 1)**2, 'Z': (2**31 - 1)**3}


# ---------- the encoder ----------
class Enc:
    """atoms: witness polys (one LaZer witness vector each); cons: R_q constraints
    lin: sum_i pub_i * atom_i + sum_j c_j <atom_a, atom_b> = rhs   (pub_i, rhs: integer polys)"""

    def __init__(self, mode='lazy', prm=None):
        assert mode in ('lazy', 'reduce')
        self.mode = mode
        self.prm = prm or PR.params()
        self.atoms = []      # dict(kind, c, deg, norm, val)
        self.cons = []       # dict(lin=[(poly, idx)], quad=[(int, i, j)], rhs=poly, tag)

    def atom(self, kind, coeffs, val, deg=None, nsq=None):
        """nsq: PUBLIC worst-case l2^2 declared to LaZer (W, Z: all-ones B; D: from the gadget shape).
        req: l2^2 bound the proof guarantees for approx vectors (LaZer contract: honest <= req/slack^2)."""
        norm = {'B': 'bin', 'Q': 'bin', 'W': 'exact', 'Z': 'approx', 'D': 'approx'}[kind]
        if nsq is None:
            nsq = {'B': 0, 'Q': 0, 'W': NSQ['W'], 'Z': NSQ['Z']}[kind]
        req = min(math.ceil(nsq * JL_INF_SLACK ** 2 * 1.01) + 1, REQ_APPROX) if norm == 'approx' else nsq
        if max(map(abs, coeffs), default=0) < 2**15:
            coeffs = array.array('h', coeffs)        # compact (LaZer witness coefficients are int16 anyway)
        self.atoms.append(dict(kind=kind, c=coeffs, deg=deg, norm=norm, val=val, nsq=nsq, req=req))
        return len(self.atoms) - 1

    # value of an atom under X -> 2 (Z: the unreduced integer b^3)
    def val(self, i):
        return self.atoms[i]['val']

    def vmax(self, i):
        return VMAX[{'B': 'bin', 'Z': 'Z'}[self.atoms[i]['kind']]]

    def reduce(self, form, y=None, quad=None, tag=''):
        """materialise y = form mod p.  form = (dict atom->coef mod p, const).
        quad = (Widx, Bidx): adds the term <W,B> with value W(2)B(2) (reduce-mode cube).
        y given (public): bound bit-exactly, no B atom."""
        terms, c = form
        tot = c + sum(a * self.val(t) for t, a in terms.items())
        tmax = c + sum(a * self.vmax(t) for t, a in terms.items())
        if quad:
            w, b = quad
            tot += self.val(b) ** 3
            tmax += VMAX['Z']
        v = tot % P
        k = tot // P
        dq = max((tmax // P).bit_length() - 1, 0)
        assert 0 <= k < 2 ** (dq + 1)
        lin = [(bits(a), t) for t, a in sorted(terms.items())]
        N = []
        for poly, t in lin:
            padd(N, pmul(poly, self.atoms[t]['c']))
        if quad:
            padd(N, pmul(self.atoms[quad[0]]['c'], self.atoms[quad[1]]['c']))
        C = bits(c) if c else []
        padd(N, C)
        By = bits(v)
        padd(N, By, -1)
        Qc = bits(k) + [0] * (dq + 1 - len(bits(k)))
        Qc = Qc[:dq + 1]
        padd(N, pmul(dense(F_POLY), Qc), -1)
        D = div_xm2(N)
        qi = self.atom('Q', Qc, k, dq)
        # worst-case D norm (public): |d_j| <= max|N_i| (division by X-2 of a poly vanishing at 2)
        nmax = sum(min(bin(a).count('1'), 31) * MC[{'B': 'bin', 'Z': 'Z'}[self.atoms[t]['kind']]]
                   for t, a in terms.items()) + (MC['Z'] if quad else 0) + bin(c).count('1') + 1 + 2 * (dq + 1)
        ndeg = max([30 + (90 if self.atoms[t]['kind'] == 'Z' else 30) for t in terms] +
                   [120 if quad else 0, 31 + dq, 31])
        lin.append(([-x for x in dense(F_POLY)], qi))
        if nmax < DSPLIT_AT:
            di = self.atom('D', D, None, nsq=ndeg * nmax * nmax)
            lin.append(([-x for x in dense(XM2)], di))
        else:
            # LaZer witness coefficients are int16 and declared l2^2 <= DCH_MAXNORMSQ:
            # D = D0 + 2^DB * D1, |D0| <= 2^(DB-1) (balanced digits)
            h = 1 << (DB - 1)
            D0 = [((v + h) % (1 << DB)) - h for v in D]
            D1 = [(v - v0) >> DB for v, v0 in zip(D, D0)]
            m1 = (nmax >> DB) + 1
            d0 = self.atom('D', D0, None, nsq=ndeg * h * h)
            d1 = self.atom('D', D1, None, nsq=ndeg * m1 * m1)
            lin += [([-x for x in dense(XM2)], d0), ([-(x << DB) for x in dense(XM2)], d1)]
        rhs = [-x for x in C]
        if y is None:
            bi = self.atom('B', By, v, 30)
            lin.append(([-1], bi))
        else:
            assert v == y
            bi = None
            rhs = padd(rhs, By)
        q = [(1, quad[0], quad[1])] if quad else []
        self.cons.append(dict(lin=lin, quad=q, rhs=rhs, tag=tag,
                              vbound=max(tmax, 2 ** (dq + 1) * P)))
        return bi, v

    def sbox(self, b):
        """S-box on materialised input atom b -> atom whose X->2 value is b^3 (lazy: Z, reduce: B)"""
        bc = self.atoms[b]['c']
        W = pmul(bc, bc)
        wi = self.atom('W', W, None)
        self.cons.append(dict(lin=[([1], wi)], quad=[(-1, b, b)], rhs=[], tag='W'))
        if self.mode == 'lazy':
            Z = pmul(W, bc)
            zi = self.atom('Z', Z, self.val(b) ** 3)
            self.cons.append(dict(lin=[([1], zi)], quad=[(-1, wi, b)], rhs=[], tag='Z'))
            return zi
        bi, _ = self.reduce(({}, 0), quad=(wi, b), tag='cube')
        return bi

    def mds(self, state):
        M = self.prm['M']
        out = []
        for i in range(24):
            d, c = {}, 0
            for j in range(24):
                m = M[i][j]
                t, cj = state[j]
                c += m * cj
                for a, x in t.items():
                    d[a] = (d.get(a, 0) + m * x) % P
            out.append(({a: x for a, x in d.items() if x}, c % P))
        return out

    def perm(self, state, first_x=None, out_y=None):
        """state: 24 linear forms (output of previous perm) or None with first_x (free input).
        returns the 24 output forms."""
        RC = self.prm['RC']
        for r in range(31):
            full = PR.is_full(r, self.prm)
            if r == 0 and first_x is not None:
                ins = [self.atom('B', bits((x + c) % P), (x + c) % P, 30) for x, c in zip(first_x, RC[0])]
                state = [({b: 1}, 0) for b in ins]
            else:
                state = [(t, (c + rc) % P) for (t, c), rc in zip(state, RC[r])]
                ins = []
                for i in range(24 if full else 1):
                    bi, _ = self.reduce(state[i], tag='in')
                    ins.append(bi)
                    state[i] = ({bi: 1}, 0)
            for i, b in enumerate(ins):
                state[i] = ({self.sbox(b): 1}, 0)
            state = self.mds(state)
        return state


# ---------- statement builder ----------
def build(k, mode='lazy', x=None, prm=None):
    prm = prm or PR.params()
    if x is None:
        x = [(i * 0x9E3779B1 + 7) % P for i in range(24)]
    y = x
    for _ in range(k):
        y = PR.permute(y, prm)
    e = Enc(mode, prm)
    st = None
    for j in range(k):
        st = e.perm(st, first_x=x if j == 0 else None)
    for i in range(24):                      # bind outputs to public canonical y
        e.reduce(st[i], y=y[i], tag='out')
    unify_req(e)
    return e, x, y


def unify_req(e, gmax=None):
    """Approx-norm vectors: LaZer (dachshund.c approx merge loop) merges CONSECUTIVE approx vectors into one
    inner commitment while min(req) >= sum of members' ensured norms (nsq*slack^2) and len <= DCH_MAXLEN;
    distinct small reqs -> one commitment each -> MAXNINCOM (200) overflow.  So approx atoms are cut into
    consecutive groups of <= gmax atoms, each with req = its sum of ensured norms (+1%).  The proof then
    guarantees ||member||^2 <= ||group||^2 <= min(req in its merged group) <= member's own req, which is
    the bound check() uses -- independent of k (a single global req grows ~ k and breaks |coef| < q/2)."""
    gmax = gmax or GROUP_MAX
    ap = [a for a in e.atoms if a['norm'] == 'approx']
    for s in range(0, len(ap), gmax):
        grp = ap[s:s + gmax]
        r = sum(math.ceil(a['nsq'] * JL_INF_SLACK ** 2) for a in grp)
        r = min(math.ceil(r * 1.01) + 1, REQ_APPROX)
        for a in grp:
            a['req'] = r

def sqrt_req():
    return math.isqrt(REQ_APPROX)


def check(e):
    """(a) every constraint holds over Z[X]/(X^256+1) and mod q with the honest witness;
    (b) soundness bounds from PROVEN norms: |coef| < q/2 and |LHS(2)| < 2^255."""
    A = e.atoms
    for a in A:
        assert len(a['c']) <= NDEG
        if a['norm'] == 'bin':
            assert set(a['c']) <= {0, 1} and all(c == 0 for c in a['c'][a['deg'] + 1:])
            assert ev2(a['c']) == a['val'] and a['val'] < 2 ** (a['deg'] + 1)
        elif a['kind'] == 'Z':
            assert ev2(a['c']) == a['val']
            assert max(map(abs, a['c'])) <= MC['Z']
        elif a['kind'] == 'W':
            assert max(map(abs, a['c'])) <= MC['W']
        assert max(map(abs, a['c'])) < 2**15                       # LaZer int16 witness coefficients
        assert sum(v * v for v in a['c']) <= a['nsq'] <= DCH_MAXNORMSQ or a['norm'] == 'bin'
        if a['norm'] == 'approx':
            assert a['nsq'] * JL_INF_SLACK ** 2 <= a['req'] <= REQ_APPROX
    half = (Q38 - 1) // 2
    worst = 0
    for c in e.cons:
        lhs = []
        for poly, i in c['lin']:
            padd(lhs, pmul(poly, A[i]['c']))
        for s, i, j in c['quad']:
            padd(lhs, [s * v for v in pmul(A[i]['c'], A[j]['c'])])
        padd(lhs, c['rhs'], -1)
        lhs = negacyclic(lhs)
        assert all(v == 0 for v in lhs), c['tag']
        assert all(v % Q38 == 0 for v in lhs)
        # proven-bound coefficient estimate (sum of l1(public) * linf(atom) bounds)
        b = sum(abs(v) for v in c['rhs'])
        for poly, i in c['lin']:
            l1 = sum(abs(v) for v in poly)
            kind = A[i]['kind']
            if kind in ('B', 'Q'):
                b += l1                       # binary (degree bound proven)
            elif kind == 'D' or (kind in ('W', 'Z') and c['tag'] in ('W', 'Z')):
                b += l1 * math.isqrt(A[i]['req'])   # PROVEN l2 bound only (approx: req incl. JL slack)
            else:
                b += l1 * MC[kind]            # Z determined exactly by its own constraint
        for s, i, j in c['quad']:
            # binary B (l1 <= 31) times a derived atom (W = B*B, linf <= MC['W']) or B
            other = A[i] if A[i]['kind'] != 'B' else A[j]
            b += abs(s) * 31 * (MC['W'] if other['kind'] == 'W' else 1)
        assert b < half, (c['tag'], b, half)
        worst = max(worst, b)
        if 'vbound' in c:
            assert c['vbound'] < 2 ** 255
    return worst


def counts(e):
    A, C = e.atoms, e.cons
    kinds = {}
    for a in A:
        kinds[a['kind']] = kinds.get(a['kind'], 0) + 1
    norm = {}
    for a in A:
        norm[a['norm']] = norm.get(a['norm'], 0) + 1
    nz = 0
    for c in C:
        nz += sum(sum(1 for v in poly if v) for poly, _ in c['lin'])
        nz += len(c['quad']) + sum(1 for v in c['rhs'] if v)
    nbin = [a for a in A if a['norm'] == 'bin']
    nz += sum(NDEG - 1 - a['deg'] for a in nbin)          # the integer degree-bound constraint
    bits = 0
    for a in A:                                            # honest witness bits (coeff widths)
        bits += NDEG * (1 if a['norm'] == 'bin' else max(abs(v) for v in a['c']).bit_length() + 1)
    return dict(witness_polys=len(A), by_kind=kinds, by_norm=norm, coeffs=len(A) * NDEG,
                witness_bits_honest=bits,
                rq_linear=sum(1 for c in C if not c['quad']),
                rq_quadratic=sum(1 for c in C if c['quad']),
                int_constraints=1, quad_terms=sum(len(c['quad']) for c in C),
                desc_nonzeros=nz)



# ---------- 8->2 glue gadgets (census.py units) ----------
def _gadgets(e):
    """add the glue gadget methods to an Enc instance (kept separate from the permutation encoder)."""
    def bit(v):                                   # bool: binary poly of degree bound 0
        return e.atom('B', [v], v, 0)

    def fe(v):                                    # a materialised canonical field value (binary, deg 30)
        return e.atom('B', bits(v), v, 30)

    def sel(b, a, c):                             # out = a + b*(c - a): exact poly identity, no reduction
        v = e.val(c) if e.val(b) else e.val(a)
        o = fe(v)
        e.cons.append(dict(lin=[([1], a), ([-1], o)], quad=[(1, b, c), (-1, b, a)], rhs=[], tag='sel'))
        return o

    def zprod(b, x, y):                           # (1-b)(x-y) = 0 on canonical binary representations
        e.cons.append(dict(lin=[([1], x), ([-1], y)], quad=[(-1, b, x), (1, b, y)], rhs=[], tag='zprod'))

    def bprod(b1, b2):
        o = e.atom('B', [e.val(b1) * e.val(b2)], e.val(b1) * e.val(b2), 0)
        e.cons.append(dict(lin=[([1], o)], quad=[(-1, b1, b2)], rhs=[], tag='bprod'))
        return o

    def addp(a, b):
        return e.reduce(({a: 1, b: 1}, 0), tag='addp')[0]

    def rcheck(v, n):                             # n-bit range check = binary poly with degree bound n-1
        assert 0 <= v < 2 ** n
        return e.atom('B', bits(v) + [0] * (n - len(bits(v))), v, n - 1)
    return dict(bit=bit, fe=fe, sel=sel, zprod=zprod, bprod=bprod, addp=addp, rcheck=rcheck)


def _diff(a, b):
    out = {}
    for k in a:
        if isinstance(a[k], dict):
            out[k] = {x: a[k].get(x, 0) - b[k].get(x, 0) for x in set(a[k]) | set(b[k])}
            out[k] = {x: y for x, y in out[k].items() if y}
        elif isinstance(a[k], int) and k != 'int_constraints':
            out[k] = a[k] - b[k]
    out['int_constraints'] = 0                    # all degree bounds share the ONE integer constraint
    return out


def gadget_costs():
    """exact marginal cost of one unit of each census gadget, each built, checked and diffed."""
    res = {}
    for name in ('sel', 'zprod', 'bprod', 'addp', 'bool', 'rbits16'):
        e = Enc('reduce')
        g = _gadgets(e)
        b1, b2 = g['bit'](1), g['bit'](0)
        x, y = g['fe'](12345), g['fe'](P - 7)
        before = counts(e)
        if name == 'sel':
            g['sel'](b1, x, y)
        elif name == 'zprod':
            g['zprod'](b1, x, y)                  # b=1: (1-b)(x-y) = 0 holds for x != y
        elif name == 'bprod':
            g['bprod'](b1, b2)
        elif name == 'addp':
            g['addp'](x, y)
        elif name == 'bool':
            g['bit'](1)
        else:
            g['rcheck'](40000, 16)
        unify_req(e)
        check(e)
        res[name] = _diff(counts(e), before)
    return res



def _census8():
    """8->2 census row (census.py, not edited). On the build box (no repo) read the staged census_8to2.json."""
    here = os.path.dirname(os.path.abspath(__file__))
    try:
        sys.path.insert(0, os.path.join(here, '..'))
        import census
        c = census.load()
        row = census.census(8, c)
        return dict(glue=row['glue'], perm_total=row['perm_total'], n_in=row['n_in'],
                    N_OUT=c['N_OUT'], MSG_ELEMS=c['MSG_ELEMS'])
    except (ImportError, OSError):
        with open(os.path.join(here, 'census_8to2.json')) as fh:
            return json.load(fh)

def tx_totals(mode='reduce'):
    """exact 8->2 totals: 602 chained-shape permutations + census glue (census.py --json, not edited)."""
    row = c = _census8()
    glue = row['glue']
    c1, c2 = counts(build(1, mode)[0]), counts(build(2, mode)[0])
    per = _diff(c2, c1)                          # marginal chained permutation (incl. its 24 output binds)
    gc = gadget_costs()
    # rbits: 16-bit limbs of v_i, v_j, fee (one deg-15 binary poly each), 3 signed 5-bit carries
    # (one deg-4 binary poly each), mu: q_e (7 bits) + r_e (24 bits) per element (two polys each)
    limbs = 64 * (row['n_in'] + c['N_OUT'] + 1) // 16
    rpolys = limbs + 3 + 2 * c['MSG_ELEMS']
    assert 16 * limbs + 3 * 5 + 31 * c['MSG_ELEMS'] == glue['rbits']
    unit = {'sel': gc['sel'], 'addp': gc['addp'], 'zprod': gc['zprod'], 'bool': gc['bool'],
            'bprod': gc['bprod']}
    tot = {k: c1[k] + (row['perm_total'] - 1) * per[k]
           for k in ('witness_polys', 'coeffs', 'rq_linear', 'rq_quadratic', 'quad_terms', 'desc_nonzeros')}
    for g, n in glue.items():
        u = gc['rbits16'] if g == 'rbits' else unit[g]
        n = rpolys if g == 'rbits' else n
        for k in tot:
            tot[k] += n * u[k]
    tot['int_constraints'] = 1
    return dict(mode=mode, perms=row['perm_total'], glue=glue, rbits_polys=rpolys,
                per_perm=per, gadget_unit=gc, total=tot)


def build_tx(mode='lazy'):
    """full 8->2 SHAPE: 602 chained perms + census glue gadgets on dummy values (exact counts of the
    statement LaZer has to handle; the wiring between gadgets is not the real tx wiring)."""
    row = c = _census8()
    glue = row['glue']
    e, x, y = build(row['perm_total'], mode)
    g = _gadgets(e)
    one, zero = g['bit'](1), g['bit'](0)
    u, v = g['fe'](12345), g['fe'](P - 7)
    for _ in range(glue['bool'] - 2):
        g['bit'](1)
    for _ in range(glue['sel']):
        g['sel'](one, u, v)
    for _ in range(glue['addp']):
        g['addp'](u, v)
    for _ in range(glue['zprod']):
        g['zprod'](one, u, v)
    for _ in range(glue['bprod']):
        g['bprod'](one, zero)
    limbs = 64 * (row['n_in'] + c['N_OUT'] + 1) // 16
    for _ in range(limbs):
        g['rcheck'](40000, 16)
    for _ in range(3):
        g['rcheck'](17, 5)
    for _ in range(c['MSG_ELEMS']):
        g['rcheck'](100, 7)
        g['rcheck'](2**23, 24)
    unify_req(e)
    return e, x, y

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--k', type=int, nargs='+', default=[1, 2, 4, 8])
    ap.add_argument('--mode', choices=['lazy', 'reduce', 'both'], default='both')
    ap.add_argument('--tx', action='store_true', help='exact 8->2 totals (602 perms + census glue)')
    a = ap.parse_args()
    PR.selftest()
    if a.tx:
        for mode in (['lazy', 'reduce'] if a.mode == 'both' else [a.mode]):
            print(json.dumps(tx_totals(mode)))
        return
    for mode in (['lazy', 'reduce'] if a.mode == 'both' else [a.mode]):
        for k in a.k:
            t = time.time()
            e, x, y = build(k, mode)
            tb = time.time() - t
            worst = check(e)
            out = dict(mode=mode, k=k, build_s=round(tb, 2), check_s=round(time.time() - t - tb, 2),
                       worst_coef_bound_log2=round(math.log2(worst), 2), **counts(e))
            print(json.dumps(out))


if __name__ == '__main__':
    main()

# License note for `contrib/xmrig/`

`0001-rx-xkd.patch` modifies the source code of [XMRig](https://github.com/xmrig/xmrig), which
is licensed under the GNU General Public License, version 3 or (at your option) any later
version. The patch is a derivative work of XMRig and is therefore licensed under
**GPL-3.0-or-later**, like XMRig itself. A copy of the license is in XMRig's `LICENSE` file
(<https://www.gnu.org/licenses/gpl-3.0.html>).

The rest of this repository stays under its own licenses (BSD-3-Clause, `LICENSE`). The patch is not
compiled into, linked into or distributed with any krado binary: the krado node, wallet
and Stratum bridge talk to a patched xmrig only over the Stratum protocol (a network socket), and
this repository does not vendor XMRig sources or ship XMRig binaries.

Anyone who distributes a patched xmrig binary must do so under the terms of the GPL (in
particular, offer the corresponding source code: XMRig at the pinned tag plus this patch).

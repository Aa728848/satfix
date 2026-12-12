#!/usr/bin/env python3
"""生成 satfix-win 的 Windows 目标表（RVA + 序言签名）。

背景：为什么 Windows 侧不能照抄 Linux 的定位方式
----------------------------------------------
Linux 版（`satfix/tools/gen_targets.py`）用 `nm` 拿到 mangled 名 -> 地址，
运行时再 `dlsym` / 读 `/proc/self/exe` 的符号表。

Windows 的 `stellaris.exe` 实测：
  * **没有 PDB**
  * 导出表只有 **110 个符号**（全是 CRT/导出转发的边角），**没有任何 C++ 符号**
  * 因此 `GetProcAddress` 拿不到 `CFixedPoint::GetRounded` 之类

所以 Windows 侧换成：**硬编码 RVA + 序言字节签名双重校验**。

  1. RVA 从静态分析得出（见下）；
  2. 运行时先按 RVA 读前 N 字节，与签名逐字节比对；
  3. 比对失败（游戏更新过 / 读不到）就**安全停用该目标并写日志**，
     绝不盲目读写内存（PLUGIN_HANDBOOK 6.4、7 节的要求）。

序言签名同时管住了两件事：RVA 漂移，以及"注入到了不是这个构建的游戏上"。

本脚本 `--check` 用同一份签名去校验目标 exe，等于把运行时的自检提前到构建期。

目标是怎么确认的
----------------
不用 `_analysis/win_linux_mapping_final_452.json` 的函数名当证据 —— 那份映射是
**字符串字面量指纹**匹配出来的，`confidence: exact` 只表示"字符串指纹唯一命中"，
**不等于**函数身份。实测反例：

  * `FUN_1408b3700` 标为 `ApplyModifierMult`，实际是 modifier token 分发器
    （把 `param_3` 与 0x2a7b/0xb5/0x31a 比较）；
  * `FUN_1408b3e00` 标为 `ApplyModifierMult`，实际是**析构函数**。

本表用的是**函数体形状确证**（定点算术的常量 + 运算符 + 调用形状），
逐条证据写在下面每个目标的 `evidence` 里，可直接用
`tools/win_dump_index.py --fun <FUN_> --body` 复核。
比对基准是 Linux 反编译（两侧 build hash 逐字节相同：
32709cf254181b032b1b309a6ea09776）。

用法::

    tools/gen_targets_win.py --check      # 校验现有头文件里的 RVA/签名是否仍匹配 exe
    tools/gen_targets_win.py              # 重新生成 src/satfix_targets_win.generated.hpp
    tools/gen_targets_win.py --exe <path>
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

try:
    import pefile
except ImportError:  # pragma: no cover
    sys.exit("需要 pefile：python -m pip install pefile")

DEFAULT_EXE = r"D:\Steam\steamapps\common\Stellaris\stellaris.exe"
IMAGE_BASE = 0x140000000
SIG_LEN = 16

# 策略（与 Linux 版的三分类一致，另加一个安全失败态）
STRAT_EXACT = "EXACT"              # 有精确饱和参考实现，可逐位比对、可替换
STRAT_INPUT_GUARD = "INPUT_GUARD"  # 危险在输入域：先把输入夹到安全域再调原函数
STRAT_OBSERVE = "OBSERVE"          # 只能判定"是否进入危险域"，只记日志
STRAT_DISABLED = "DISABLED"        # 地址已确证但 ABI 未确认：拒绝安装（安全失败）

# ---------------------------------------------------------------------------
# 已确证的目标
#
# (key, 可读名, RVA, 策略, 证据)
#
# 确认过的 RVA；签名由脚本从 exe 读出（不手打，避免抄错）。
# ---------------------------------------------------------------------------
CONFIRMED: list[tuple[str, str, int, str, str]] = [
    (
        "cfx_get_rounded",
        "CFixedPoint::GetRounded() const  /  GetRounded64() const",
        0x01B50CE0,
        STRAT_EXACT,
        "【4.5.3 重定位】掩码字节全等，全 .text 唯一命中；.pdata 无条目=叶子函数（预期），旧 50B 全同。位移 +0x4B70，"
        "win dump FUN_141b4c170（17 行）："
        "lVar1=*p1; lVar2=lVar1-50000; if(-1<lVar1) lVar2=lVar1+50000; return lVar2/100000; "
        "与 Linux 的 CFixedPoint::GetRounded/GetRounded64（反编译 8599412/8599430，两函数体**完全相同**）"
        "逐字一致。MSVC 的 COMDAT 折叠把这两个相同函数合并成了一份，所以只有一个地址 —— "
        "这与「脚本里查 GetRounded 得 0 命中、GetRounded 形状的孪生只有 1 个」互相印证。"
        "已实测溢出：INT64_MAX -> 游戏得 -92233720368547，饱和版 +92233720368547。",
    ),
    (
        "cfx_to_fp15",
        "CFixedPoint::operator fpml::fixed_point<long long,48,15>() const",
        0x01B50C10,
        STRAT_EXACT,
        "【4.5.3 重定位】掩码字节全等，唯一命中；叶子函数无 .pdata 条目（预期）；旧 87B 全同。位移 +0x4B70，"
        "**ABI 靠调用点确证，不是靠猜**。同族有两个实例，签名不同："
        "(a) FUN_141b4c0a0：*param_2 = ((*param_1 % 100000)*0x40000000)/0xc3500000 "
        "+ (*param_1/100000)*0x8000；调用点 `FUN_141b4c0a0(&DAT_1431517c8, local_368)` —— "
        "**目标是第二个参数**（rbx 里的 sret 槽），源在 rcx（this）。"
        "这正是 CFixedPoint::operator fpml<...,15>() const（Linux 反编译 8599274）。"
        "(b) FUN_14075a370：*param_1 = ((param_2 % 100000)*0x40000000)/0xc3500000 "
        "+ (param_2/100000)*0x8000；调用点 `FUN_14075a370(&local_res20, 1000)` —— "
        "**第二个参数是标量**（1000/10000/100000/1000000），所以它是另一个带**缩放参数**的"
        "换算（反方向：把某个定点值换成另一种刻度），**不是** operator fpml。"
        "我最初把 0x75A370 当成 operator fpml 并按「rdx 传值」写 detour，"
        "活体探针立刻打脸：四个输入全返回同一个常数 1767657313（连 x=0 都不是 0），"
        "因为 rdx 其实是一个缩放标量（我传进去的指针低 32 位成了缩放值）。"
        "这条经验值得记：**函数体一样不等于 ABI 一样**，参数含义要看调用点。"
        "现在指向 0x1B4C0A0，签名 longlong* fn(longlong* ret /*rdx*/, longlong* src /*rcx*/)。",
    ),
    (
        "apply_mul_cfx",
        "CModifier::ApplyModifierMult(CFixedPoint&, CModifier const&, ModifierType, bool)",
        0x0036E990,
        STRAT_EXACT,
        "【4.5.3 重定位】掩码字节全等，唯一命中；.pdata 起点 size=286 与旧 286 相同。位移 +0xA10，"
        "**用「调用者」定位成功的**（函数体指纹分不出来，见 5.1）。"
        "方法：Linux 侧有 78 个函数调用 ApplyModifierMult，其中 35 个带字符串字面量；"
        "取 `CalcStarbaseCapacity`（它的 STARBASE_CAPACITY_MAX_REACHED 唯一命中 Windows "
        "dump 的 FUN_14073c540），发现它两次调用 `FUN_14036df80` —— 而后者体内正是"
        "`*(DAT_142814390 + 0xa0 + param_4*0xb0)` 的类型表查找 + `(v*m)/100000` + 拆分回退。"
        "与 Linux 962696 **逐行对应**："
        "`if (0x7ffffffe < (int)param_4) { *param_1 = 100000; return; }` 对应 "
        "`if (param_3 != 0x7fffffff)`；`*param_2 = (v*m)/100000`（**就地改写 CFixedPoint&**）"
        "对应 `*param_1 = lVar6`；`*param_1 = local_10; return param_1`（sret 返回**实际倍率**）"
        "对应 `return puVar4`。"
        "**为什么能做成 EXACT**：它返回实际生效的倍率，所以 detour 可以"
        "（1）先读入参 v0，（2）调原函数拿到真实倍率 m_eff，（3）用 cfx::mul 复算精确值并比对，"
        "完全**不需要**重新实现 CModifier 的类型表查找 —— 也就绕开了「逆清它内部结构」这个难题。"
        "ABI：sret — rcx=返回槽（倍率），rdx=CFixedPoint& 被就地改写，r8=CModifier const*，"
        "r9d=ModifierType，第 5 参数(bool)=栈上传。",
    ),
    (
        "apply_mul_fp15",
        "CModifier::ApplyModifierMult(fpml::fixed_point<...,15>&, CModifier const&, ModifierType, bool)",
        0x0036EAB0,
        STRAT_EXACT,
        "【4.5.3 重定位】掩码字节全等，唯一命中；.pdata 起点 size=206 与旧 206 相同。位移 +0xA10，"
        "与 apply_mul_cfx 地址相邻（0x36E0A0 vs 0x36DF80），是同一族的第二个重载。"
        "体内把 `operator fpml::fixed_point<...,15>` **内联**了（所以按「调用 FUN_141b4c0a0」"
        "搜不到，我一开始就是这么搜空的）："
        "`*param_2 = (((local_10 % 100000) * 0x40000000) / 0xc3500000 + (local_10 / 100000) * 0x8000)"
        " * *param_2 >> 0xf;` —— 与 Linux 962872 的"
        "`CFixedPoint::operator_cast_to_fixed_point(...); *param_1 = local_18 * *param_1 >> 0xf;` 一致。"
        "同样**返回实际倍率**（`*param_1 = local_10`），所以也能做成 EXACT。"
        "ABI：同 apply_mul_cfx，只是第 5 个 bool 参数在这里恒为 0（内联调用）。",
    ),
    (
        "cfx_round_to",
        "CFixedPoint::RoundTo(CFixedPoint const&)",
        0x01B50D20,
        STRAT_OBSERVE,
        "【4.5.3 重定位】掩码字节全等，唯一命中；.pdata 起点 size=282 与旧 282 相同。位移 +0x4B70，"
        "win dump FUN_141b4c1b0（31 行）与 Linux CFixedPoint::RoundTo（反编译 8599448）同构："
        "先按 `lVar3 + 0x53e2d6238da3U < 0xa7c5ac471b47` 判量级（0x53e2d6238da3 = 2^62/5 量级的安全界），"
        "小量级走 `(lVar3*100000)/200000`、大量级走 `(lVar2%200000)*100000/200000 + (lVar3%100000)*100000/200000` "
        "的拆分路径，最后 `*param_1 = lVar3 - lVar3 % lVar2; return lVar3 / lVar2;` —— "
        "结尾这三行与 Linux 版的 `*(ulong *)this = uVar3 - (long)uVar3 % (long)uVar4; "
        "return (long)uVar3 / (long)uVar4;` 逐字对应。"
        "**ABI**：非 sret，返回值在 rax；rcx = this（会被就地改写），rdx = 除数(CFixedPoint const&)。"
        "**为什么是 OBSERVE**：Linux 侧同样只观测（记录 divisor==0 与 v+divisor/2 溢出），"
        "没有写精确饱和参考实现 —— 它的拆分路径要逐位等价重写成本高，先看实机有没有 divisor==0。",
    ),
    (
        "cfx_atan2",
        "CFixedPoint::Atan2(CFixedPoint const&, CFixedPoint const&)",
        0x01B50E40,
        STRAT_OBSERVE,
        "【4.5.3 重定位】810B 全同，唯一命中；.pdata 把整段切成 4 块（8/543/9/250=810）。位移 +0x4B70，"
        "win dump FUN_141b4c2d0（98 行，Linux Atan2 也是这个量级）同时命中 **Atan2 的五个标志常量**："
        "`0x132cb`(= 3.1416/4 × 1e5，Linux 版 `(long)(uVar8 * 0x132cb) / 100000` 用的就是这个)、"
        "`0x39863`(= 3.1416 × 1e5，Linux 版的 `lVar5 = 0x39863`)、"
        "`0x53e2d6238da3`、以及安全域常量 `0xb504f333`/`0x16a09e667`。"
        "五个常量同时出现，是这一族里最强的一次指纹命中。"
        "**ABI**：sret(param_1=rcx 返回槽, param_2=rdx 第一个 CFixedPoint, param_3=r8 第二个)。"
        "**为什么是 OBSERVE**：Linux 侧同样只观测（记录参数平方会溢出的量级），"
        "原因写在 Linux README 第 5 节：Atan2 是多项式逼近，重写逐位等价参考实现成本高且容易错。",
    ),
    (
        "var_multiply",
        "CMultiplyVariableEffect::ExecuteActual(CEventScope&) const",
        0x0177C660,
        STRAT_OBSERVE,
        "【4.5.3 重定位】掩码字节全等，唯一命中；.pdata 起点 size=604 与旧 604 相同；其 10 个调用点全部按同一顺序对上（见 cfp_getvalue 条）。位移 +0x4760，"
        "**RVA 已更正 —— 旧的 0x00231640 装错了函数，见下。**"
        "确证方式（字符串 + 调用者语义）：Linux 版 CMultiplyVariableEffect::ExecuteActual "
        "（反编译 6574198-6574255）里有一条独占的诊断串 "
        "`multiply_variable: variable %s is not set for scoped %s '%s' at %s`。"
        "在 Windows dump 里按该串检索，**唯一命中 FUN_141777f00**。"
        "体形也逐条对上：先 FUN_1409f7df0(scope, this+0xc0) 取变量（= Linux 的 "
        "AccessVariablePointer）、变量未设时走上面那条串、否则 FUN_14034d500(this+0xf0,…) 取 "
        "CFixedPointVariableValue::GetValue（= Linux 的 (this+0xe8)，MSVC 把值成员排到 0xf0）、"
        "FUN_140227390 取当前值（= CVariables::GetVariable）、"
        "FUN_1407aae10(…, v*d/1e5) 写回（= CVariables::SetVariable）。"
        "四个 helper 的对应关系是从 Linux 的调用序一一对出来的，不是猜的。"
        "**旧 RVA 为什么错**：0x00231640 体内有 `type*0xb0 + 0x9c + DAT_142814390` 的 "
        "CModifier 类型表掩码查表，并就地累加 `*(param_1+0x38)` 的 0x10 步长数组 —— "
        "那是 CModifier 惯用法，**不是变量系统**；它既没有那条诊断串，也没有上面四个 helper。"
        "（真正的 CModifier 放大出口是 apply_mul_cfx=0x36DF80，那条路已经单独确证。）"
        "ABI：void fn(this /*rcx*/, CEventScope* /*rdx*/)。",
    ),
    (
        "var_add",
        "CAddVariableEffect::ExecuteActual(CEventScope&) const",
        0x0177BF60,
        STRAT_OBSERVE,
        "【4.5.3 重定位】掩码字节全等，唯一命中；.pdata 起点 size=137 与旧 137 相同。位移 +0x4760，"
        "确证方式（调用者法 + 体形比对）：先用**已确证的** var_multiply（0x1777F00）"
        "提取出它调用的 4 个 helper RVA（0x9F7DF0 / 0x34D500 / 0x227390 / 0x7AAE10），"
        "再在 dump 里找「同时调用这 4 个」的函数 —— 命中 6 个（正是变量效果家族），"
        "其中**不含乘法安全域常量 0xb504f333 的 26 行成员有两个**：0x1777800 与 0x1777C80。"
        "读体区分：0x1777800 写回 `local_res18[0] + lVar2`（= 值 + 当前变量，加法），"
        "0x1777C80 写回 `lVar2 - local_res18[0]`（= 当前变量 - 值，减法）。"
        "对照 Linux：CAddVariableEffect::ExecuteActual（6573500）写回 `puVar2 + lVar3` "
        "（= GetValue 的返回值 + GetVariable 的返回值，**纯加法、无符号处理**），"
        "而 CSubtractVariableEffect 走的是另一套（带减法语义）。"
        "所以 0x1777800 = CAddVariableEffect。"
        "**为什么是 OBSERVE 而不是 EXACT**：Linux 侧虽然列 EXACT，但它的 EXACT 依赖"
        "**先读到 v0**（hook 前 GetVariable）再复算饱和加法；Windows 上 v0 的读取路径是 "
        "FUN_140227390 + 名字 CString 布局，尚未验证，贸然 EXACT 会写坏存档。"
        "先用 OBSERVE 计数、看实机量级，确认 helper 语义后再升级。"
        "ABI：void fn(this /*rcx*/, CEventScope* /*rdx*/)。",
    ),
    (
        "cfx_get_rounded_fp15",
        "CFixedPoint::GetRounded(fpml::fixed_point<long long,48,15> const&)",
        0x01B50C70,
        STRAT_OBSERVE,
        "【4.5.3 重定位】掩码字节全等，唯一命中；叶子函数无 .pdata 条目（预期）；旧 111B 全同。位移 +0x4B70，"
        "win dump FUN_141b4c100（23 行）与 Linux CFixedPoint::GetRounded(fpml::fixed_point<...> "
        "const&)（反编译 8599289）结构同构："
        "uVar3 = x<1 ? (-(uint)((x & 0x7fff)!=0) & 0x8000) + x : x; "
        "lVar4 = (int)(uVar3 >> 0xf); lVar2 = ((x + lVar4*-0x8000) * 0xc3500000) >> 0xf; "
        "*ret = (int)(((lVar2 - (ulonglong)(lVar2<1)) + 0x4000) >> 0xf) + lVar4*100000;"
        "四个特征常量（0x8000、0xf、0xc3500000、0x4000）与 Linux 版逐一对上。"
        "**为什么是 OBSERVE**：它中间有 (…)*0xc3500000 的 64 位乘，可能与游戏其它定点运算一样"
        "在极大输入下 wrap；但 Linux 侧也没为它写精确饱和参考实现（同列为 OBSERVE），"
        "所以这里只计数、不判罚，先看实机有没有异常量级。"
        "意外收获：它紧邻已确证的 GetRounded（0x1B4C170），说明 CFixedPoint 的成员在 "
        "0x1B4C0A0..0x1B4CE80 成簇排布 —— 这是继续定位其余 CFixedPoint 成员的捷径。"
        "**★ ABI 勘误（2026-11-06，v0.4.1）**：FUN_141b4c100 的签名是 "
        "`longlong* (longlong* param_1, ulonglong* param_2)`，体内 "
        "`uVar1 = *param_2; *param_1 = ...; return param_1;` —— 这是 **sret 两参**："
        "rcx = 输出槽、rdx = 输入。v0.4.0 按「单参、输入在 rcx」写 detour，"
        "调用蹦床时只转发 rcx，rdx 被自己的日志调用改写 —— 首次调用就会读到垃圾，"
        "而该函数正是**科技成本计算**（其调用者 FUN_140426d90 引用 "
        "TECH_COST_EMPIRE_SIZE / TECH_COST_OVERLORD）用的四舍五入原语，"
        "所以表现为「游牧国家研究科技 CTD」。修复后探针：0 -> 0、0x8000 -> 100000、"
        "-0x8000 -> -100000。完整现场见 README §0.3.1。",
    ),
    (
        "shield_max",
        "NShipUtil::CalcMaxShieldHitPoints(CBaseDesignImplementation const&, CModifier const&, "
        "CFleet const*, CToolTip*)",
        0x00A15DC0,
        STRAT_EXACT,
        "【4.5.3 重定位】掩码字节全等，唯一命中；.pdata 起点 size=2960 与旧 2960 相同。位移 +0x4040，"
        "**按「CShipSize 修正类型表偏移」确证，两条独立签名同时命中。**"
        "签名一（表偏移）：Linux 版体内有 6 个该表的索引常量 "
        "0x1614c/0x16158/0x161fc/0x16208/0x162ac/0x162b8（= ModifierType 枚举值，"
        "护盾专用的 7 个修正），逐个在 110843 个函数块里检索，**全部只出现在 FUN_140a11d80**。"
        "签名二（结构偏移）：体内从 param_2 读 `+0x130`，与 Linux 反编译 "
        "（1335625-1336177，`*(param_9 + 0x130)`）一致。"
        "签名三（邻居）：Linux 里 CalcMaxHitPoints/CalcMaxShieldHitPoints/CalcMaxArmorHitPoints "
        "连续排布，Windows 里 FUN_140a112a0/FUN_140a11d80/FUN_140a12910 也连续，"
        "且 armor 已由 0x15fec/0x15ff8/0x160a8 独立确证为第三位 —— 位置关系吻合。"
        "ABI：sret（体内 `*param_1 = ...` 6 处、`return param_1`），与 Atan2 同形。"
        "**为什么是 OBSERVE**：Linux 侧同列 OBSERVE（护盾上限 = 船体尺寸基础值 × 一连串乘法修正，"
        "其中大量乘法被内联，现有 ApplyModifierMult 钩子抓不到）。判据：正常护盾上限必 ≥ 0 且 "
        "不会离谱；负数或量级异常 = 几乎必然是 wrap。",
    ),
    (
        "armor_max",
        "NShipUtil::CalcMaxArmorHitPoints(CBaseDesignImplementation const&, CModifier const&, "
        "CFleet const*, CToolTip*)",
        0x00A16950,
        STRAT_EXACT,
        "【4.5.3 重定位】掩码字节全等，唯一命中；.pdata 起点 size=2558 与旧 2558 相同。位移 +0x4040，"
        "**本目标的确证强度最高：常量三元组在 110843 个函数块里唯一。**"
        "Linux 版体内有装甲专用的表索引常量 0x15fec/0x15ff8/0x160a8；"
        "把这三个常量同时作为检索条件扫过全部函数块，**命中数 = 1**，就是 FUN_140a12910。"
        "（对比：同族的 hull 用 0x13b7c/0x13b88/0x13c38/0x15398/0x15448，shield 用 "
        "0x1614c/0x16158/0x16208/0x162b8 —— 三者的常量集互不相交，所以这个判据不会串台。）"
        "签名二：体内从 param_2 读 `+0x70`，与 Linux 反编译 1336255 的 "
        "`*(undefined1 **)(param_9 + 0x70)` 逐字对上。"
        "ABI：sret（`*param_1 = ...` 6 处、`return param_1`）。"
        "**为什么是 OBSERVE**：与 shield 同理，Linux 侧也列为观测点。",
    ),
    (
        "hull_max",
        "NShipUtil::CalcMaxHitPoints(CBaseDesignImplementation const&, CModifier const&, "
        "CFleet const*, CToolTip*)",
        0x00A152E0,
        STRAT_EXACT,
        "【4.5.3 重定位】掩码字节全等，唯一命中；.pdata 起点 size=2784 与旧 2784 相同。位移 +0x4040，"
        "**按「CShipSize 修正类型表偏移」确证。**签名一（表偏移）：Linux 版体内有船体专用的 "
        "索引常量 0x13b7c/0x13b88/0x13c2c/0x13c38/0x1538c/0x15398/0x1543c/0x15448，"
        "逐个检索后 0x13b7c/0x13b88/0x13c38/0x15398/0x15448 **只出现在 FUN_140a112a0**"
        "（0x13c2c/0x1538c/0x1543c 在本函数里以其它形式被折叠掉了）。"
        "签名二（结构偏移）：体内从 param_2 读 `+0x10`，与 Linux 反编译 "
        "（1335070-1335619，`*(param_9 + 0x10)`）一致。"
        "签名三（邻居）：它是这三个连续函数里的**第一个**，与 Linux 的排布顺序一致"
        "（Linux 1335620 CalcMaxHitPoints → 1336178 CalcMaxShieldHitPoints → 1336667 "
        "CalcMaxArmorHitPoints；Windows 0xA112A0 → 0xA11D80 → 0xA12910）。"
        "ABI：sret（`*param_1 = ...` 6 处、`return param_1`）。"
        "**为什么是 OBSERVE**：与 shield 同理，Linux 侧也列为观测点。",
    ),
    (
        "cfx_sqrt",
        "CFixedPoint::Sqrt() const  /  fixed_int64::sqrt(fixed_int64*)",
        0x01B4D540,
        STRAT_INPUT_GUARD,
        "【4.5.3 重定位】掩码字节全等，唯一命中；.pdata 起点 size=686 与旧 686 相同。位移 +0x4B70，"
        "**用「调用者法」定出来的（与 apply_mul_cfx 同一套路，本轮第二次奏效）。**"
        "先找 Linux 里谁调用 Sqrt：只有 CalcDistance(1987515)、"
        "SetCardinalPatronAttunement、HackyButSafeSqrt、CalculateTargetRotationAndSpeed 四个。"
        "其中 CalcDistance 体内同时调用 Sqrt 与 SafeSqrt，且带一个独特常量 0xf4241(=1000001)；"
        "按该常量在 Windows 侧检索得到 3 个候选，其中 FUN_140997d30 含 CFixedPoint 专属魔数 "
        "0x29f16b11c6d1e109 与平方安全界 0xb504f333 —— 读体确认它是 CalcDistance 同构体，"
        "而它调用的 FUN_141b489d0 正是 Sqrt。"
        "**体形确证**（与 Linux 8599313 逐步同构）："
        "`lVar1=*src; if (1 < lVar1) { lVar3 = lVar1/2;`（初始猜测 = x/2）"
        "`lVar7 = (lVar1*1000)/100000;`（收敛容差 = sqrt 的 1/100 近似）"
        "`do { lVar5 = lVar3*lVar3/100000 - lVar1;`（牛顿残差）"
        "`lVar4 = lVar5*100000/(2*lVar3); lVar6 = lVar3 - lVar4; }`（牛顿更新）"
        "`while ((lVar7 < lVar5 || lVar5 < -lVar7) && lVar4 != 0 && lVar6 != lVar3);`"
        "—— 循环条件与 Linux 的 `(uVar5 < -uVar8 || uVar8 < uVar5) && uVar2 != 0` 逐项对应。"
        "ABI：sret（`*param_1 = lVar6; return param_1`）。"
        "**注意**：Linux 版返回 ulong（RAX），Windows 版走 sret 写回 —— 同一算法的两种 ABI 表达，"
        "所以这里按 Windows 的实际机器码定签名，不照抄 Linux。"
        "策略 INPUT_GUARD：Linux 侧的判据是「负输入会被当巨大无符号数迭代，结果无意义」，"
        "所以只在 x<0 时记一行。",
    ),
    (
        "cfx_safe_sqrt",
        "CFixedPoint::SafeSqrt() const",
        0x01B51170,
        STRAT_OBSERVE,
        "【4.5.3 重定位】掩码字节全等，唯一命中；.pdata 起点 size=573 与旧 573 相同。位移 +0x4B70，"
        "**从上一步的结果顺出来的**：确证 Sqrt(0x1B489D0) 后找它的调用者，"
        "发现 FUN_141b4c600 既是「Sqrt 的调用者」又是「被 7 个函数调用的公用入口」。"
        "读体与 Linux CFixedPoint::SafeSqrt() const（8599678）**逐行同构**："
        "`if (x < 0x2711)`（=10001，安全域下界）→ `x *= 100`（乘 100 进域）"
        "→ `Sqrt(&x)` → `if (r + 0xb504f333 < 0x16a09e667) r = r*10000/100000;`"
        "（= r/10）`else` 走 `((r % 100000) * 10000)/100000 + (r/100000)*10000` 的拆分路径；"
        "否则（x >= 0x2711）先循环 `while (2999999999 < x) { x = x*1000/100000; n++; }`"
        "把 x 缩进域、记下缩放次数 n，算完再 `do { r *= 10; } while (n--)` 补回来。"
        "常量 0x2711 / 10000 / 1000 / 2999999999 与 Linux 版**逐个对上**。"
        "**为什么是 OBSERVE**：Linux 侧同列 OBSERVE，判据是「x<0 时原实现结果无意义」。"
        "ABI：sret（`longlong* fn(longlong* ret /*rcx*/, const longlong* src /*rdx*/)`）。",
    ),
    (
        "diplo_weight",
        "CPopJob::CalcDiplomaticWeight(CPopGroup const&) const",
        0x00839B40,
        STRAT_OBSERVE,
        "【4.5.3 重定位】整段 666B 被 .pdata 切成 5 个连续块（43+74+524+5+20=666，与旧 size 完全相同），所以整段字节比对会在尾部失配；按指令形状对齐后**前 178 条指令逐条相同**，差异只在收尾（旧版把 rbx 存回栈、新版没有 —— 寄存器分配差异）。位移 +0x14D0，"
        "**本轮最有价值的一个 —— 用「NDefines 名字 thunk」定出来的全新方法。**"
        "难点背景：这个函数在 Linux 里**没有任何直接调用者**（只有 4 处提及，全是它自己），"
        "所以「调用者法」对它无效；而按守卫密度筛出 24 个候选、按结构偏移 `+0x808` 命中 0 个。"
        "**突破口**：Paradox 的 NDefines 名字字符串（如 `DIPLOMACY_WEIGHT_POP_BASE`）"
        "确实存在于 exe 的 .rdata（VA 0x142360e08）。"
        "扫 .text 找 rip-relative 引用它的指令，**各只有 1 处**，落在 0x382580 / 0x3825a0。"
        "反汇编那两处是一个 5 指令 thunk："
        "`mov rcx,rdx; lea r9,[全局]; lea rdx,[\"NGameplay\"]; lea r8,[\"<名字>\"]; "
        "jmp <注册函数>` —— 于是**名字 -> 全局地址**的对应关系被直接读出来："
        "`DIPLOMACY_WEIGHT_POP_BASE -> 0x143151010`、"
        "`DIPLOMACY_WEIGHT_POP_HAPPINESS -> 0x143151008`。"
        "再在全部 110843 个函数块里找「同时读这两个全局」的函数 —— **命中数 = 1**，就是本函数。"
        "**体形逐条对上 Linux（1177404-1177484）**："
        "`param_3+8` 虚调用（Linux `param_10+8` 的 vtable slot）、"
        "`param_1+0x18` 取 CJobType（同偏移）、"
        "`param_1+0xec` 计数 / `param_1+0xe0` 数组（**两个偏移与 Linux 完全相同**）、"
        "`(arr)[i*2+1] * 100000`、"
        "`(lVar4 * DAT_143151010)/100000`（= 乘 POP_BASE）、"
        "`FUN_14067eec0(param_3)`（= CPopGroup::HasHappiness）、"
        "`(uVar5 * DAT_143151008)/100000`（= 乘 POP_HAPPINESS）、"
        "`*(param_3+0x8b0)` 再相乘、最后 `uVar5 + lVar4` 求和并写回 sret。"
        "**顺带解答了上轮的疑问**：Linux 读 `param_10+0x808`，Windows 读 `param_3+0x8b0` —— "
        "这就是为什么按 `+0x808` 检索命中 0 个。MSVC 布局差异又一次得到实证。"
        "ABI：sret（`*param_2 = uVar5; return param_2`），"
        "签名 `longlong* fn(const void* self /*rcx*/, longlong* ret /*rdx*/, const void* group /*r8*/)`。"
        "策略 OBSERVE：与 Linux 同 —— 外交权重是各项加权和，**不可能为负**；"
        "返回负数或量级离谱就是 wrap 的证据，不需要复算。",
    ),
    (
        "mpe15",
        "NCombatRules::CalcMilitaryPowerExponent(fpml::fixed_point<long long,48,15>, "
        "fpml::fixed_point<long long,48,15>)",
        0x00A0E4E0,
        STRAT_OBSERVE,
        "【4.5.3 重定位】掩码字节全等，唯一命中；.pdata 起点 size=356 与旧 356 相同。位移 +0x4040，"
        "**靠「NDefines 名字法」顺出来的（第三个方法，本轮第二次用它破局）。**"
        "上两轮对这个目标完全卡住：调用者法无效（调用者不带独占字符串）、"
        "常量法无效（Linux 的 0x15bf1 与 0x7fffffff8000 在 Windows 侧都是 0 次）、"
        "递归判据无效（73 个自递归函数里没有一个是它）。"
        "本轮先用 NDefines 名字法建出 **2369 个** (名字, 组, 全局地址) 三元组"
        "（解析器用已确证的 DIPLOMACY_WEIGHT_POP_BASE/HAPPINESS 做校准，"
        "两者地址与前面独立确证的结果**完全一致**，证明解析器可信），"
        "于是拿到 `MILITARY_POWER_EXPONENT -> 0x1431505B0`（组 = NShip）。"
        "顺着它找到唯一读它的函数 FUN_140a08960，它把这个 define 当**指数**"
        "传给 `FUN_140a0a610` —— 那就是幂函数。"
        "`FUN_140a0a610` 的移位是 `<<7` / `>>7` / `0x80` / `0x7f`，是 **fp7** 编码，"
        "所以它是 mpe7；而它紧邻的 `FUN_140a0a4a0`（同样的体形、同样调用一个 log2 辅助）"
        "移位是 `<<0xf` / `>>0xf` / `0x8000` / `0x7fff`，是 **fp15**，即本目标。"
        "**编码判定与 Linux 完全吻合**：Linux mpe15 体内的掩码常量是 "
        "0x7fffffff8000 / 0xffffffffffff8000（fp15 的 0x7fff/0x8000），"
        "Linux mpe7 的是 0x7fffffff80 / 0xffffffffffffff80（fp7 的 0x7f/0x80）。"
        "体形也一致：都是「处理负指数 -> 调 log2 辅助 -> 累加收敛循环」，"
        "收敛条件都是 `while (sum != next + sum)`（加下一项不再改变和即停）。"
        "ABI：sret —— `longlong* fn(longlong* out /*rcx*/, const longlong* base /*rdx*/, "
        "const longlong* exp /*r8*/)`。"
        "**注意参数顺序**：Linux 版是 (out, 指数, 底数)，Windows 是 (out, 底数, 指数) —— "
        "两者相反。这是本轮第 4 次「同族函数 ABI 顺序不一致」的实例。"
        "策略 OBSERVE：Linux 侧同 —— 只记录「中间积会撑爆 int64」的调用，不改数值"
        "（pow 的等价饱和实现风险高）。",
    ),
    (
        "mpe7",
        "NCombatRules::CalcMilitaryPowerExponent(fpml::fixed_point<long long,56,7>, "
        "fpml::fixed_point<long long,56,7>)",
        0x00A0E650,
        STRAT_OBSERVE,
        "【4.5.3 重定位】掩码字节全等，唯一命中；.pdata 起点 size=341 与旧 341 相同。位移 +0x4040，"
        "与 mpe15 同源、同一轮确证（见上条）。判据是**编码**："
        "本函数用 `<<7` / `>>7` / `0x80` / `0x7f` / `0xffffffffffffff80`，"
        "是 fpml 的 7 位小数编码；而 Linux mpe7 体内的掩码常量正是 "
        "0x7fffffff80 / 0xffffffffffffff80 / 0xffffffffffffff00 —— 逐个对上。"
        "**额外证据**：唯一读 `MILITARY_POWER_EXPONENT` 的函数 FUN_140a08960 "
        "就是调用本函数（不是 0xA0A4A0），且它整条路径都用 `>> 7` / `>> 8` 的移位 —— "
        "说明军力权重那条代码路径确实走 fp7 编码。"
        "它还有一个专用的 log2 辅助 FUN_140a0a840（fp7 版），"
        "与 mpe15 用的 FUN_140a0a770（fp15 版）成对。"
        "ABI 与 mpe15 相同：`longlong* fn(longlong* out, const longlong* base, "
        "const longlong* exp)`。策略 OBSERVE，同 Linux。",
    ),
    (
        "damage_per_day",
        "NShipUtil::CalcAverageDamagePerDay(CBaseDesignImplementation const&, ...) "
        "—— 设计师面板的「伤害」",
        0x00A18CA0,
        "EXACT",
        "【4.5.3 重定位】掩码字节全等，唯一命中；.pdata 起点 size=4336 与旧 4336 相同。位移 +0x4040，"
        "**先错了一次，这里是改正后的结论。**"
        "第一版按独占常量 0xb50679d3 在**全库**搜，得到 3 个候选，我挑了行数最接近的 "
        "FUN_1403c2910（851 行）—— 那是**错的**：实测打开舰船面板时它算出来的是"
        "「单件武器」的倍率（obj+0x98 = 24.5 / 19.5 这类小值），"
        "而且面板那个 -4380077663777.92 从来不出现在它里面。"
        "**改正方法（更硬的判据）**：三个上限函数（hull 0xA112A0 / shield 0xA11D80 / "
        "armor 0xA12910）都在 NShipUtil 片区，所以伤害也该在附近。"
        "扫 0xA00000..0xA20000 这 218 个函数，只看「有定点乘法或调 d29f10/d29dd0」的，"
        "得到 0xA14C60（614 行）—— 它紧跟 CalcMaxSpeed(0xA14150) 之后。"
        "**决定性证据：ModifierType 序列逐个相同**。"
        "Linux CalcAverageDamagePerDay 依次调 GetModifierValue 的 type 是 "
        "0x3a / 0x40 / 0x168 / 0x41 / 0x1d2 / 0x1d3 / 0x230（7 个）；"
        "Windows FUN_140a14c60 是 **完全相同的 7 个、相同顺序**。"
        "（对照：先前那个错的 FUN_1403c2910 只用了 0x41/0x168/0x230 三个。）"
        "**溢出点**：L594-596 那次 `lVar8 = (plVar10 * plVar13) / 100000` 是裸 64 位乘，"
        "没有饱和 —— 面板「总计 × 射速倍率」在这里 wrap。"
        "用户实测：总计 15467.84 × 射速 +1000000000000%（= 1e10 倍）"
        "= 1.55e14 游戏单位 = 1.55e19 存储值 > INT64_MAX(9.22e18) -> 负值。"
        "**为什么是 EXACT**：`r` 就是函数的 sret 返回槽（`return param_1`），"
        "**专门用来放返回值**，不是共享结构里的某个字段 —— 写它不会碰到别的统计项。"
        "判据本身很硬：伤害 = 总计 × 倍率，**不可能为负**，"
        "出现负值或 > 9.2e13 游戏单位就必然是 wrap，直接封顶到 INT64_MAX 即可。"
        "实测现场（同一函数连续三次调用）："
        "`*ret = 2078190048`（20781.90，正常）-> "
        "`*ret = 1915870600908122664`（19158706009081.23，wrap）。",
    ),
    (
        "ship_size_max_hp",
        "CShipSize::PostReadInit() —— 解析完 ship_sizes/*.txt 后的 max_hitpoints 饱和兜底",
        0x00D30A70,
        STRAT_EXACT,
        "【4.5.3 重定位】字节比对 0.775（因结构偏移漂移），改按指令形状比对：**424 vs 421 条，相似度 0.9941**，唯一高分候选（第二名 0.3356）；.pdata 单条起点 size=1870（旧 1858）。唯一差异是把「cmp [rax+..], ecx」展开成「cmp r14d, ecx / jl ../ cmp ecx, [rax+..]」。位移 +0x5390，"
        "**症状**：`ship_sizes/*.txt` 的 `max_hitpoints` 是脚本浮点字面量，游戏转定点时"
        "**不做饱和**；超过 `INT64_MAX/1e5 = 92233720368547`（92 万亿游戏单位）就 wrap 成负数，"
        "舰船设计界面的「基础船体」显示成负数/垃圾值。\n"
        "**为什么现有 hull_max 钩子救不了**：`NShipUtil::CalcMaxHitPoints` 读的基础值就是"
        "`*(design + 0x10)`，而它**本身已被写坏**（负数）。我们的重算也读同一个坏值，"
        "于是 `sat == v`，回写闸门第一层 `if (sat != v)` 永远不成立 —— "
        "**同向错**，游戏与我们从同一个坏值出发算出相同的结果。\n"
        "**定位方法（调用者法 + 独占字符串）**：\n"
        "  (1) Linux `CShipSize::ReadMember`（反编译 3898531）体内有两条**独占**字符串：\n"
        "      `[%s] combat_max_speed has been removed, only max_speed is used now.` 与\n"
        "      `[%s] combat_rotation_speed has been removed, only rotation_speed is used now.`\n"
        "      在 Windows dump 里按该串检索，**唯一命中 FUN_140d26c70**（1303 行），"
        "      即 Windows 的 `CShipSize::ReadMember`。\n"
        "  (2) **token 与偏移逐字对上**（决定性）：Linux L3899279-3899287 是\n"
        "      `case 0x2de0: pCVar20 = this + 0x670;` / `case 0x2de1: this + 0x658;` /\n"
        "      `case 0x2de3: pCVar20 = this + 0x678;`；\n"
        "      Windows L2390508-2390581 是 `if (param_3 == 0x2de0) { FUN_141baeaa0(param_2,param_1+0x670); }` /\n"
        "      `case 0x2de1: FUN_141baeaa0(param_2,param_1+0x658);` /\n"
        "      `case 0x2de3: FUN_141baeaa0(param_2,param_1+0x678);`。\n"
        "      token 与目标偏移**三个全同**，且 `FUN_141baeaa0(reader, slot)` 就是 Linux 的\n"
        "      `CReader::Read(param_10,(long *)pCVar20)`（同一个裸读定点原语，无饱和）。\n"
        "      ⚠️⚠️ **但 ReadMember 的 `param_1` 不是 CShipSize 的分配基址！**\n"
        "      Windows 的 CShipSize 子对象基址是 `+0x40`（虚表槽 0x18 上挂的是 adjustor thunk，\n"
        "      `FUN_140d30400` 用 `(**(code **)(param_4[8] + 0x18))(param_4 + 8, param_2)` 调用，\n"
        "      thunk 再 +0x38 修正）。所以 Linux 的 `ship_size + 0x678` 在 Windows 上是\n"
        "      `self + 0x40 + 0x678 = self + 0x6b8`。**照抄 0x678 会去改一个 bool** ——\n"
        "      实测 0x678 上只有 0/1，而 0x6b8 上是 200/300/600/1200 这类船体量级。\n"
        "  (3) **本目标取的是 PostReadInit 而不是 ReadMember**：ReadMember 每个 token 调一次，"
        "      且它是**虚函数**（Linux 有 `non-virtual thunk to CShipSize::ReadMember`，"
        "      Windows 侧经 adjustor thunk 进入，没有可直接 patch 的唯一入口）。\n"
        "      PostReadInit 在**整个 CShipSize 读完之后**"
        "      每个 ship size 调一次，是「解析期」与「已缓存对象」之间**唯一**的公共收敛点：\n"
        "      Linux `TSingleObjectGameDatabase<CShipSizeDatabase,CShipSize,true>::PostReadInit`\n"
        "      （3905199）循环 `CShipSize::PostReadInit(*(CShipSize **)(*(long *)(this + 0x50) + uVar2*8))`，\n"
        "      且 `ReadExistingEntry`（3905267）在重建对象后也调它 —— **两条路径都覆盖**，\n"
        "      所以已存盘的旧设计/存档里缓存的坏值也会被兜住。\n"
        "  (4) **函数体指纹也一致**：Windows FUN_140d2b6e0（L2393237-2393542）体内有 Linux\n"
        "      PostReadInit 的三条独占报错串 `\"%s upgrade size %s not found in database.\"`、\n"
        "      `\"use_ai_design_role_from: invalid ship size '%s' in ship size '%s'\"`、\n"
        "      `\"invalid component set \\\"%s\\\" in ship size %s\"`，"
        "      以及同形的 `DAT_1431128f0 + 0x60` 哈希表查找 + `*(char*)(lVar6+4) != -1` 取实体。\n"
        "**ABI（由两处调用点确证，不是靠函数体猜）**：\n"
        "  签名 `void FUN_140d2b6e0(longlong *param_1)` —— **单参数**。\n"
        "  调用点一（L2396756，DB 的 PostReadInit 循环）：\n"
        "      `FUN_140d2b6e0(*(undefined8 *)(*(longlong *)(param_1 + 0x50) + lVar2 * 8));`\n"
        "  调用点二（L2396823，ReadExistingEntry 重建后）：\n"
        "      `if (param_5 != '\\0') { FUN_140d2b6e0(param_4); }`\n"
        "  两处都只传**一个指针**，即 `CShipSize* this`（rcx）；与 Linux 的\n"
        "  `void __thiscall CShipSize::PostReadInit(CShipSize *this)` 完全同形。\n"
        "  → detour 签名 `void fn(void* self)`，rcx=this。\n"
        "**偏移 0x6b8 是在 Windows 侧实测出来的（手册 6.4 的硬要求，不照抄 Linux）**：\n"
        "      用活体探针把「已确证的面板基础值」与 CShipSize 对象做**同对象关联** ——\n"
        "      `ship_size_of(design)`（已确证的 helper 0x30E990）拿到本设计的 CShipSize，\n"
        "      再拿 `*(design + 0x10)`（= `base_raw`，**已确证**就是面板显示的那个基础船体值），\n"
        "      然后在该 CShipSize 的 0x00..0xe00 全范围扫「值 == base_raw」的槽位。\n"
        "      实测日志：`DIAG HULLMAP size=0000000404731EA0 base_raw=5000000000 (50000.0000) 命中偏移: 6b8`\n"
        "      —— **只命中 0x6b8 一处**（连续 3 次调用都是它），且 50000.0 与该设计的船体量级相符。\n"
        "      对照实测：0x678 上只有 0/1（标志位），0x6b8 上是 1/100/200/300/400/600/1200/2400…\n"
        "      这种「整游戏单位」的船体取值分布（与脚本 `@corvette_hp = 200` 一致）。\n"
        "      ★ 这一步是**独立于 Linux** 的：它只用到本插件**已经确证**的\n"
        "      `ship_size_of` 与 `design + 0x10`，不依赖任何 Linux 结构偏移。\n"
        "**判据（宁可漏报，不可误改）**：船体基础值**不可能为负** —— "
        "`max_hitpoints` 是脚本里的正数，负值只可能来自定点 wrap。\n"
        "所以判据是「读回 `self + 0x6b8`（上面实测确证的 Windows 偏移）"
        "若 < 0 → 封顶到 `INT64_MAX`」，与现有护盾/伤害的封顶值一致。"
        "**只改负值**，任何正常正数一律不动，因此不存在误改风险。\n"
        "**为什么 B（面板显示）不需要独立修**：见 README 0.1.16 —— "
        "`CShipDesignStats::AddFromShipSize`（Linux 3871554）体内 "
        "`SShipDesignStat::Add((SShipDesignStat *)this,(long *)(param_10 + 0x678),4,...)` "
        "**直接读 CShipSize 的 max_hitpoints 字段**并累加进 `CCalculatedValues` 的首成员；"
        "而 `RecalcSpecialValues`（3865179）在每次设计重建时调 `CalcStats` 重算 —— "
        "也就是上面那条 HULLMAP 探针实测到的 `base_raw`。"
        "所以修好源头，A 与 B 同时正确，无需第二个钩子。\n"
        "**实机验证**：`共装上 19/19 个钩子（跳过 0）`、"
        "`首次调用: CShipSize::PostReadInit`，"
        "调用计数 737 次（一局读完全部 ship size，含 22 个 mod）。",
    ),
]

# ---------------------------------------------------------------------------
# 尚未确证的目标（Linux 版里有，Windows 侧还没定位）
#
# 明确列出来而不是假装支持：插件会在启动日志里报告"未定位 N 个"，
# 后续用同样流程（win_fingerprint.py 出候选 -> 读函数体确证）逐个补。
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# 4.6 重定位（2026-11：Cygnus v4.6.0，exe build 0x6AF6BDEC）
#
# 用**覆盖表**而不是就地改上面的元组，理由有两个：
#   1) 上面那份 4.5.3 的 RVA 与证据是历史记录，出问题要能回看；
#   2) 覆盖表一眼能看出「本轮到底改了哪些地址」。
#
# 方法（本轮实际用到，按可靠性排序）：
#   a) 掩码字节比对：把 4.5.3 的函数体字节从 Ghidra 工程 stellaris-c453 取出
#      （tools/relocate/probe_old_bytes_453.py），把 call/jmp 的 rel32 与
#      rip-relative 的 disp32 打成通配，再扫新 exe 的 .text（scan_in_new_exe.py）。
#   b) 立即数「落进某个寄存器」检索：ModifierType 是第 4 个参数走 r9d，于是
#      mov r9d,<type_add> 与 mov r9d,<type_mul> 同时出现就是强指纹
#      （locate46.py scan-imm-fn）。三个上限函数靠这一条在全库唯一命中。
#   c) 独占字符串 / 8 位行号常量：ship_size_max_hp 靠 Linux 4.6 的三条报错串。
#   d) .pdata 分块形状：diplo_weight 的 43/74/524/5/20 五块与旧版逐块相同。
#
# 4.6 的 ModifierType 枚举整体位移（hull 0x1e/0x1f -> 0x20/0x21 等），
# 所以**不能**拿 4.5.3 的编号当 4.6 的判据 —— 一律从 4.6 Linux 反编译重读。
# ---------------------------------------------------------------------------
RVA_46: dict[str, int] = {
    "cfx_get_rounded":        0x01CFF460,
    "cfx_to_fp15":            0x01CFF360,
    "cfx_get_rounded_fp15":   0x01CFF3C0,
    "cfx_round_to":           0x01CFF4A0,
    "cfx_atan2":              0x01CFF5C0,
    "cfx_sqrt":               0x01CFBC90,
    "cfx_safe_sqrt":          0x01CFF8F0,
    "apply_mul_cfx":          0x004025F0,
    "apply_mul_fp15":         0x00402730,
    "var_multiply":           0x018E8E40,
    "var_add":                0x018E83D0,
    "mpe15":                  0x00BAE130,
    "mpe7":                   0x00BAE2A0,
    "cvars_findget":
        "【4.6 新增】新址 0x0088D120（CPdxUnorderedMap<CString,CFixedPoint>::FindGet）。判据与 ABI 来自 4.6 Windows"
        "反汇编 _analysis/relocate46/dis_mul46.txt：var_multiply 读值点 0x018E9001 前 rcx=容器(r14)、rdx=[rsp+0x240]、r8d=token(bx)，"
        "返回 rax 即被 [rax] 直接读为 v0；var_add 读值点 0x018E846C 同构。与写回 0x0088D260 的 entry+0x10 互证。"
        "⚠ ABI 变了：longlong* fn(container=rcx, out=rdx, token=r8d)，非旧的 (vars, name)。",
    "hull_max":               0x00BB4A60,
    "shield_max":             0x00BB52E0,
    "armor_max":              0x00BB5CD0,
    "damage_per_day":         0x00BB7D70,
    "diplo_weight":           0x00916BA0,
    "ship_size_max_hp":       0x00E42660,
    "access_var_pointer":     0x00B00910,
    "cvars_get":              0x00295C10,
    "cvars_set":              0x0088D260,
    "cfp_getvalue":           0x003E3CF0,
    "cvars_findget":          0x0088D120,
    "ship_size_of":           0x003AEA80,
    "modifier_value":         0x00E40D40,
}

EVIDENCE_46: dict[str, str] = {
    "cfx_get_rounded":
        "【4.6 重定位】掩码字节全等，全 .text 唯一命中（保留字节 49/49）；叶子函数无 .pdata（预期）。"
        "位移 +0x1AE780。新址 0x01CFF460。",
    "cfx_to_fp15":
        "【4.6 重定位】掩码字节全等，唯一命中（87/87）。位移 +0x1AE750。新址 0x01CFF360。",
    "cfx_get_rounded_fp15":
        "【4.6 重定位】字节变了，改按常量+结构定：新址 0x01CFF3C0。"
        "证据一（常量）：体内同时有 0x7fff / 0xf / 0xc3500000 / 0x4000 / 0x186a0，以及 "
        "cqo + and edx,0x7fff + add + sar 0xf 的「加半个再取整」技巧 —— 与 4.5.3 本函数的指纹逐个对上。"
        "证据二（簇间距）：它紧跟 cfx_to_fp15（0x01CFF360，已确证）之后 +0x60，"
        "与 4.5.3 里两者的间距 0x60 完全一致；再往后 +0xA0 就是 cfx_get_rounded(0x01CFF460)。"
        "证据三（ABI 不变）：mov r8,rcx / mov rcx,[rdx] ... mov [r8],rax / mov rax,r8 —— sret 两参，"
        "rcx=输出槽、rdx=输入，与 v0.4.1 勘误后的签名一致。"
        "★ 行为变化：4.6 给这个换算加了饱和钳位（上界 0xa7c5ac47、下界 0xffffffff583a53b9，"
        "越界直接写 0xffffffffffff / 0xffff000000000001）。游戏侧这一步已经自愈 —— "
        "插件在这里的判据要按「游戏已经会饱和」来读，别把钳位当成新的溢出证据。",
    "cfx_round_to":
        "【4.6 重定位】掩码字节全等，唯一命中；.pdata 起点长度 282 与旧 282 完全相同。新址 0x01CFF4A0。",
    "cfx_atan2":
        "【4.6 重定位】掩码字节全等（810B），唯一命中；.pdata 首块 8B 与旧记录「8/543/9/250」一致。"
        "新址 0x01CFF5C0。",
    "cfx_sqrt":
        "【4.6 重定位】掩码字节全等，唯一命中；.pdata 起点长度 686 与旧 686 相同。位移 +0x1AE750。新址 0x01CFBC90。",
    "cfx_safe_sqrt":
        "【4.6 重定位】掩码字节全等，唯一命中；.pdata 起点长度 573 与旧 573 相同。新址 0x01CFF8F0。",
    "apply_mul_cfx":
        "【4.6 重定位】新址 0x004025F0（横跨 3 个连续 .pdata 块：76 + 88 + 153 = 317 字节，旧 286；"
        "增量来自 4.6 把 fp15 归约内联进来）。判据仍是调用者法：STARBASE_CAPACITY_MAX_REACHED 唯一命中"
        "函数 0x0080C1F0（CCountry::CalcStarbaseCapacity，3468 字节），它在 0x0080CDB1 / 0x0080CE3F"
        "两次 call 本函数 —— 与 4.5.3 的定位路径完全同构。体形旁证：类型表查找 mov rdi,[DAT+type*0xb0+0xa0]、"
        "bool 分支对倍率 ±100000、(v*m)/100000 的安全域判定 + ÷100000 魔数 0x29f16b11c6d1e109、"
        "就地写 [rsi] 且 sret 写返回槽。ABI（调用点 0x0080CD90 起实证）：lea rcx,[rbp+0x148]=返回槽、"
        "lea rdx,[rbp+0x140]=被就地改写的值、mov r8,rdi=CModifier*、mov r9d,0xf7=ModifierType、"
        "mov byte[rsp+0x20],0=第 5 个 bool（栈）—— 与 4.5.3 一致。"
        "排他：0x002D3750 是它内部用的类型表查找助手（无乘法、无 sret、无就地写）。",
    "apply_mul_fp15":
        "【4.6 重定位】新址 0x00402730（单块 .pdata，222 字节，旧 206）。与 cfx 重载紧邻（0x4025F0 结束于"
        "0x40272D，间隔 3 字节对齐），顺序与 4.5.3 一致（cfx 在前更长）。判据：体内内联了 cfx_to_fp15 的归约"
        "（0x29f16b11c6d1e109 >> 0xe、×0x40000000/0xc3500000、<<0xf、0x186a0），再 imul [rsi] / sar rdx,0xf /"
        "写回 [rsi]，sret 写 [rdi]=实际倍率；本重载没有 bool 分支（与 4.5.3 相同）。"
        "ABI（调用点 0x0108EC9D / 0x0109A080 实证）：rcx=返回槽、rdx=被就地改写的 fp15 引用、"
        "r8=CModifier*（[rbp+0x160]+0x3630 子对象）、r9d=ModifierType（从 moddef+0x970 的 +0x80 读出）；"
        "调用后 add rsi,[rbp+0x168] 确证就地改写。",
    "var_multiply":
        "【4.6 重定位】新址 0x018E8E40（683 字节，旧 604，.pdata start=True）。判据：独占诊断串"
        " multiply_variable: variable ... is not set for scoped ...（VA 0x026B6FB0）在 exe 里唯一命中，"
        "唯一引用点落在本函数（0x018E8F88）；13 个直接 call 与 4.6 Linux CMultiplyVariableEffect::ExecuteActual 同构。"
        "★ 4.6 的变量存储换成了 token 键控哈希表：读值走 0x0088D120、写回 0x0088D260、取值 0x00B00910，"
        "旧的 CVariables::GetVariable/SetVariable 已不在该链上 —— 因此本目标的影子复算已在插件里停用"
        "（kVarShadowSupported=false），只保留计数。ABI：void fn(this=rcx, scope=rdx)，未变。",
    "var_add":
        "【4.6 重定位】新址 0x018E83D0（233 字节，旧 137，.pdata start=True）。与 var_multiply 共被调集合"
        "（0xB00910 / 0x88D120 / 0x3E3CF0 / 0x88D260），写回是 add r8,[rdi]（GetValue + 当前值，纯加法），"
        "且体内没有乘法安全界常量 —— 与 CAddVariableEffect 一致。排他：同簇 0x018E8A90 是减法（sub [rdi],val）、"
        "0x018E99D0 含 idiv（取模）、0x018E9F00 调 0x1CFF4A0（除法路径）。ABI：void fn(this=rcx, scope=rdx)。",
    "access_var_pointer":
        "【4.6 重定位】新址 0x00B00910（234 字节，旧 205，.pdata start=True）。判据：每个 var_* 的首个 call"
        "（var_multiply 0x018E8EC3 / var_add 0x018E8450），体内建 local_ 前缀（len 6）+ 三分支 CEventScope，"
        "与 4.5.3 同构。⚠ ABI 变了：第二参从 CString const* 变成 uint16 token，三参并两参 ——"
        "long long fn(scope=rcx, token=edx)。插件目前不再调用它（影子复算停用）。",
    "cvars_set":
        "【4.6 重定位】新址 0x0088D260（97 字节，旧 108，.pdata start=True）。判据：每个 var_* 的末位写回 call"
        "（var_multiply 0x018E90CE / var_add 0x018E849C）；体内 FNV（0x811c9dc5 / 0x1000193）+ Emplace +"
        "写 entry+0x10，与 0x0088D120 读 +0x10 互证。⚠ ABI 变了：void fn(vars=rcx, token=edx, value=r8)。"
        "插件目前不再调用它。",
    "cfp_getvalue":
        "【4.6 重定位】新址 0x003E3CF0（2077 字节，旧 1470，.pdata start=True）。判据：体内大 switch 的魔数集合"
        "（0x3216 / 0x2bef 等约 150 个字面量）与 4.6 Linux CFixedPointVariableValue::GetValue 吻合；"
        "var_multiply 在 0x018E8486 一带以 this+0x298 为第一参调用它。长度增加来自新增的 token-map 分支。"
        "插件目前不再调用它。",
    "hull_max":
        "【4.6 重定位】新址 0x00BB4A60（长度 2171，.pdata start=True）。判据是 ModifierType 立即数对："
        "加算 0x20、乘算 0x21 都以 mov r9d,imm 喂给 GetModifierValue(0x140E40D40)，这两个数字同时出现在"
        "同一个函数里的情况，在 4.6 的 142,256 个 .pdata 函数中唯一。旁证：船级表 lea rax,[rip+0x1E76D90]"
        " -> 0x2A2BCA4，movzx ebx,byte[r12+0x468] 取等级；同时调用 ship_size_of 与 modifier_value。"
        "ABI 由调用点 0x00BAD340 确证：lea rcx,[rsp+0xa0]=sret 返回槽、rdx=design、r8=mods、r9=fleet、"
        "[rsp+0x20]=tooltip(传 0)，与 4.5.3 完全一致。体积从 2784 降到 2171 是因为 4.6 把 tooltip 分支拆出去了。",
    "shield_max":
        "【4.6 重定位】新址 0x00BB52E0（长度 2535，.pdata start=True）。判据同 hull：加算 0x30、乘算 0x31 的"
        "mov r9d,imm 对在全库唯一；船级对 0x1d4/0x1d5 也在体内（仍在「友方领土」分支里）；船级表 -> 0x2A2BD1C。"
        "ABI 同 hull（sret：rcx=返回槽, rdx=design, r8=mods, r9=fleet, 栈=tooltip）。",
    "armor_max":
        "【4.6 重定位】新址 0x00BB5CD0（长度 2295，.pdata start=True）。判据同 hull：加算 0x26、乘算 0x27 的"
        "mov r9d,imm 对在全库唯一；船级对 0x1d2/0x1d3；船级表 -> 0x2A2BCE0。ABI 同 hull。",
    "damage_per_day":
        "【4.6 重定位】新址 0x00BB7D70（长度 3721，.pdata start=True，旧 4336 同量级）。判据仍是 ModifierType"
        "序列，但数字必须从 4.6 Linux 体重读：4.6 是 0x3c / 0x43 / 0x170 / 0x44 / 0x1df / 0x1de / 0x23f"
        "（4.5.3 是 0x3a/0x40/0x168/0x41/0x1d2/0x1d3/0x230），以 r9d 按同序喂给 GetModifierValue(0x140E40D40)；"
        "全库能同时命中 7/7 的只有本函数（次优 0x00727DAC 只中 6/7，缺 0x3c，上下文是数组遍历，排除）。"
        "旁证：独占安全界常量由 0xb50679d3 变为 0xb504f333（与 4.6 Linux 一致）；片区上紧跟三个上限函数。"
        "ABI：sret，rcx=返回槽（写回 *ret 即面板值），调用点 0x00BAD584 调用后立即 mov rcx,[rsp+0xa0] 把结果"
        "当值继续算，证明 rcx 是独占返回槽。★ 4.5.3 那个「按 0xb50679d3 全库搜」的坑不要重走。",
    "diplo_weight":
        "【4.6 重定位】新址 0x00916BA0。证据一：掩码字节一致率 0.9952（620/623），差异只在收尾的寄存器分配。"
        "证据二：.pdata 把整段切成 43 + 74 + 524 + 5 + 20 = 666 五块，与 4.5.3 记录的分块逐块相同。",
    "ship_size_max_hp":
        "【4.6 重定位】新址 0x00E42660（长度 2172，.pdata start=True，旧 1870 同量级）。判据是三条独占报错串"
        "（从 4.6 Linux CShipSize::PostReadInit 抄）：upgrade size not found in database / "
        "use_ai_design_role_from: invalid ship size / invalid component set —— 各自 find-str 唯一命中，"
        "xref 全落本函数（例：引用点 0x00E42BEA）。旁证：8 位行号常量 0x54f/0x55e/0x56d 与 Linux 一致；"
        "序言 movzx eax,[rcx+0x9f8] + cmp al,0xa 对应 Linux this[0x9b8]==0xa（+0x40 子对象错位）。"
        "ABI（三个调用点实证，均只传一个指针）：0x002B1BA6 / 0x002B1D20 / 0x00E43710 —— void fn(void* self)，"
        "rcx=this。⚠ 结构偏移 0x6b8 必须在 4.6 上活体重新确证（随构建用活体探针扫值相等槽位复核）。",
    "cvars_get":
        "【4.6 重定位】掩码字节全等，唯一命中；.pdata 起点长度 217 与旧 217 相同。位移 +0x6E950。新址 0x00295C10。"
        "注意：4.6 的变量效果链已不再调用它（改走 token 键控哈希表），它只是同码仍在。",
    "ship_size_of":
        "【4.6 重定位】掩码字节全等，唯一命中；长度 69 与旧 69 相同。位移 +0x9F750。新址 0x003AEA80。",
    "modifier_value":
        "【4.6 重定位】掩码字节全等，唯一命中；长度 312 与旧 312 相同。位移 +0x111BE0。新址 0x00E40D40。"
        "★ 配套改动：体内的 ModifierType 元数据表在 4.6 改成「先取全局指针再索引」—— 0xE40D64 "
        "mov r15,qword ptr [rip+0x1BE8F85]（指针变量 RVA 0x2A29CF0，静态映像里为 0，启动后才填），随后 "
        "imul rcx,rax,0xb0 + mov eax,[rcx+r15+0xa8] + shr eax,5 + test al,1。插件侧已改为运行时解引用该指针。",
}

# ---------------------------------------------------------------------------
# 4.6.1 重定位（2026-12：Corona Borealis v4.6.1，exe build 0x6B07CC2B）
#
# 这是 4.6 的小版本补丁，没有新的 Linux 符号转储，也没有保留 4.6.0 的 exe。
# 因此不能再做「旧机器码掩码扫描」；改用旧生成头文件里的 16 字节序言签名做
# 全 .text 扫描，再用 .pdata 起点/长度、函数体指纹和调用点交叉确证。
#
# 结果高度一致：代码按区块整体平移，且各目标的函数长度与 4.6.0 逐项相同。
#   CFixedPoint 簇             +0x7700
#   变量效果簇                 +0x3C80
#   NShipUtil / 军力簇         +0x1940
#   ShipSize / ModifierValue   +0x1AB0
#   外交权重                   +0x15F0
#   变量 helper 簇             +0x16A0
#   NShipUtil 前段 / cvars_get +0x980 / +0x7B0
#   数据段（三个船级表 + ModifierType 元数据指针）统一 +0xC030
#
# 注意：下面的签名并非都全库唯一（hull/shield/armor 共享序言，damage 等也有
# 同形序言）。每个地址的确认依据写在 EVIDENCE_461 里，不能只看签名。
# ---------------------------------------------------------------------------
RVA_461: dict[str, int] = {
    "cfx_get_rounded":        0x01D06B60,
    "cfx_to_fp15":            0x01D06A60,
    "cfx_get_rounded_fp15":   0x01D06AC0,
    "cfx_round_to":           0x01D06BA0,
    "cfx_atan2":              0x01D06CC0,
    "cfx_sqrt":               0x01D03390,
    "cfx_safe_sqrt":          0x01D06FF0,
    "apply_mul_cfx":          0x00402F70,
    "apply_mul_fp15":         0x004030B0,
    "var_multiply":           0x018ECAC0,
    "var_add":                0x018EC050,
    "mpe15":                  0x00BAFA70,
    "mpe7":                   0x00BAFBE0,
    "hull_max":               0x00BB63A0,
    "shield_max":             0x00BB6C20,
    "armor_max":              0x00BB7610,
    "damage_per_day":         0x00BB96B0,
    "diplo_weight":           0x00918190,
    "ship_size_max_hp":       0x00E44110,
    "access_var_pointer":     0x00B02250,
    "cvars_get":              0x002963C0,
    "cvars_set":              0x0088E900,
    "cfp_getvalue":           0x003E4670,
    "cvars_findget":          0x0088E7C0,
    "ship_size_of":           0x003AF400,
    "modifier_value":         0x00E427F0,
}

EVIDENCE_461: dict[str, str] = {
    "cfx_get_rounded":
        "【4.6.1 重定位】旧 0x01CFF460 + 0x7700 -> 0x01D06B60。16 字节序言在 .text 唯一命中；"
        "叶子函数无 .pdata（预期）；函数体仍是 x±0xC350 后 /0x186A0 的同一实现。",
    "cfx_to_fp15":
        "【4.6.1 重定位】旧 0x01CFF360 + 0x7700 -> 0x01D06A60。16 字节序言唯一命中；"
        "体内仍有 0x29F16B11C6D1E109、0xC3500000、左移 15 等 CFixedPoint->fp15 归约常量。",
    "cfx_get_rounded_fp15":
        "【4.6.1 重定位】旧 0x01CFF3C0 + 0x7700 -> 0x01D06AC0。序言唯一命中；叶子函数；"
        "与 cfx_to_fp15 的间距仍是 0x60，与 cfx_get_rounded 的间距仍是 0xA0，簇内相对布局不变。",
    "cfx_round_to":
        "【4.6.1 重定位】旧 0x01CFF4A0 + 0x7700 -> 0x01D06BA0。该序言在 .text 有 25 处，"
        "不能只靠签名；候选地址的 .pdata 长度为 282，与 4.6.0 完全相同，且位于已确证的 "
        "cfx_to_fp15/get_rounded_fp15/get_rounded 簇之后，簇平移一致。",
    "cfx_atan2":
        "【4.6.1 重定位】旧 0x01CFF5C0 + 0x7700 -> 0x01D06CC0。序言唯一命中；.pdata 仍是 "
        "8 / 543 / 9 / 250 = 810 字节四块，分块形状与 4.6.0 逐块相同。",
    "cfx_sqrt":
        "【4.6.1 重定位】旧 0x01CFBC90 + 0x7700 -> 0x01D03390。序言唯一命中；.pdata 起点长度 686，"
        "与 4.6.0 相同；体内仍有牛顿迭代与 0xB504F333 平方安全界。",
    "cfx_safe_sqrt":
        "【4.6.1 重定位】旧 0x01CFF8F0 + 0x7700 -> 0x01D06FF0。该序言有 7 处同形函数；只有本候选 "
        "同时满足 .pdata 长度 573 与簇平移 +0x7700，且体内 call 0x01D03390（已确证的 Sqrt）。",
    "apply_mul_cfx":
        "【4.6.1 重定位】旧 0x004025F0 + 0x980 -> 0x00402F70。序言唯一命中；.pdata 仍是 "
        "76 + 88 + 153 = 317 字节三块。调用者法仍成立：0x0080D8C0 的 .pdata 长度 3468，"
        "在 0x0080E481 / 0x0080E50F 两次 call 本函数，与 4.6.0 的 CalcStarbaseCapacity 路径同形。",
    "apply_mul_fp15":
        "【4.6.1 重定位】旧 0x00402730 + 0x980 -> 0x004030B0。序言唯一命中；.pdata 单块 222 字节，"
        "与 4.6.0 相同；与 apply_mul_cfx 紧邻，顺序不变；体内仍内联 CFixedPoint->fp15 归约。",
    "var_multiply":
        "【4.6.1 重定位】旧 0x018E8E40 + 0x3C80 -> 0x018ECAC0。序言有 5 处同形；本候选 .pdata 长度 683 "
        "与 4.6.0 相同，并同时 call 0x00B02250（AccessVariablePointer）、0x0088E7C0（FindGet）、"
        "0x003E4670（GetValue）、0x0088E900（SetVariable）—— 与 4.6 token 链逐项对上。"
        "体内 token/控制位偏移仍是 this+0xC0 / +0xE8 / +0x298。",
    "var_add":
        "【4.6.1 重定位】旧 0x018E83D0 + 0x3C80 -> 0x018EC050。序言有 5 处同形；本候选 .pdata 长度 233 "
        "与 4.6.0 相同，调用 0x00B02250 / 0x0088E7C0 / 0x003E4670 / 0x0088E900，写回点是 "
        "0x018EC113 的 add r8,[rdi]（纯加法），与乘法版区分明确。",
    "hull_max":
        "【4.6.1 重定位】旧 0x00BB4A60 + 0x1940 -> 0x00BB63A0。三上限共享序言（19 处），本候选靠 "
        ".pdata 长度 2171 与 ModifierType 序列 0x20/0x21 唯一确定；体内 movzx [design+0x468]，"
        "船级表 lea 0x00BB684D -> 0x2A37CD4，并 call ship_size_of 0x003AF400 / modifier_value 0x00E427F0。",
    "shield_max":
        "【4.6.1 重定位】旧 0x00BB52E0 + 0x1940 -> 0x00BB6C20。三上限共享序言，本候选靠 .pdata 长度 2535、"
        "ModifierType 0x30/0x31 与条件船级对 0x1D4/0x1D5 唯一确定；船级表 lea 0x00BB708C -> 0x2A37D4C。",
    "armor_max":
        "【4.6.1 重定位】旧 0x00BB5CD0 + 0x1940 -> 0x00BB7610。三上限共享序言，本候选靠 .pdata 长度 2295、"
        "ModifierType 0x26/0x27 与条件船级对 0x1D2/0x1D3 唯一确定；船级表 lea 0x00BB7ABE -> 0x2A37D10。",
    "damage_per_day":
        "【4.6.1 重定位】旧 0x00BB7D70 + 0x1940 -> 0x00BB96B0。序言有 136 处同形，本候选靠 .pdata 长度 3721、"
        "紧跟三上限函数、以及完整的 ModifierType 序列 0x3C / 0x43 / 0x170 / 0x44 / 0x1DF / 0x1DE / 0x23F "
        "唯一确定（7/7，按 r9d 同序喂给 GetModifierValue）。",
    "diplo_weight":
        "【4.6.1 重定位】旧 0x00916BA0 + 0x15F0 -> 0x00918190。序言唯一命中；.pdata 仍是 "
        "43 + 74 + 524 + 5 + 20 = 666 字节五块，与 4.6.0 逐块相同。",
    "mpe15":
        "【4.6.1 重定位】旧 0x00BAE130 + 0x1940 -> 0x00BAFA70。该序言有两处同形（mpe15/mpe7）；"
        "本候选 .pdata 长度 356 与 mpe15 记录一致，体内为 <<15 / >>15（fp15 编码），并 call 0x00BAFD40。",
    "mpe7":
        "【4.6.1 重定位】旧 0x00BAE2A0 + 0x1940 -> 0x00BAFBE0。同族第二处；.pdata 长度 341 与 mpe7 "
        "记录一致，体内为 <<7 / >>7（fp7 编码），并 call 0x00BAFE10。",
    "ship_size_max_hp":
        "【4.6.1 重定位】旧 0x00E42660 + 0x1AB0 -> 0x00E44110。序言有 340 处同形，但本候选的 .pdata "
        "长度 2172 与 4.6.0 完全相同；体内两条报错串 xref 落在本函数（0x00E444BE `use_ai_design_role_from: "
        "invalid ship size`、0x00E4469A `invalid component set`）；直接调用点 3 个：0x002B2368 / "
        "0x002B2632 / 0x00E45228，与 4.6.0 的三调用点结构一致。",
    "access_var_pointer":
        "【4.6.1 重定位】旧 0x00B00910 + 0x1940 -> 0x00B02250。该序言有 3 处同形；本候选 .pdata 长度 234 "
        "与 4.6.0 相同，且是 var_multiply/var_add 的首个 helper 调用目标，身份由调用点反向确证。",
    "cvars_get":
        "【4.6.1 重定位】旧 0x00295C10 + 0x7B0 -> 0x002963C0。序言有 38 处同形；本候选 .pdata 长度 217 "
        "与 4.6.0 相同，体内仍是 call 0x01CFDAB0 算哈希、按 (hash&mask)*0x40 + [this+8] 定桶、"
        "call 0x021E5D70 比较 CString。该 helper 当前只验签、不参与变量链。",
    "cvars_set":
        "【4.6.1 重定位】旧 0x0088D260 + 0x16A0 -> 0x0088E900。序言唯一命中；.pdata 长度 97 与 4.6.0 相同；"
        "仍由 var_multiply/var_add 的末位写回点调用。",
    "cfp_getvalue":
        "【4.6.1 重定位】旧 0x003E3CF0 + 0x980 -> 0x003E4670。序言唯一命中；.pdata 长度 2077 与 4.6.0 相同；"
        "仍由 var_multiply/var_add 以 this+0x298 调用。",
    "cvars_findget":
        "【4.6.1 重定位】旧 0x0088D120 + 0x16A0 -> 0x0088E7C0。序言唯一命中；.pdata 长度 166；"
        "var_multiply/var_add 的读值 call 均指向本地址，与 cvars_set 0x0088E900 相距 0x140，与旧版相同。",
    "ship_size_of":
        "【4.6.1 重定位】旧 0x003AEA80 + 0x980 -> 0x003AF400。该序言有 5 处同形；本候选 .pdata 长度 69 "
        "与 4.6.0 相同，且被 hull/shield/armor 三处重算链共同调用，身份由调用点反向确证。",
    "modifier_value":
        "【4.6.1 重定位】旧 0x00E40D40 + 0x1AB0 -> 0x00E427F0。序言不唯一；身份由三上限函数与 damage 的调用点"
        "（0x00BB6845 / 0x00BB7084 / 0x00BB7AB6 等）以及 .pdata 长度 312 共同确证。体内 0x00E42814 的 "
        "mov r15,[rip+0x1BF3505] 指向新的元数据指针变量 RVA 0x2A35D20（旧 0x2A29CF0 + 0xC030），"
        "随后仍是 type*0xB0 + 0xA8 的位掩码查表。",
}
# ---------------------------------------------------------------------------
# 4.6.2 重定位（2026-12-09：Corona Borealis v4.6.2，exe build 0x6B12A621）
#
# 这是 4.6.1 之后的小版本补丁：没有 4.6.2 的 Linux 符号转储，也没有保留 4.6.1 的
# exe。因此同样只能用 4.6.1 生成头文件里的 16 字节序言做全 .text 扫描；签名撞车时
# 绝不取首命中，必须再用 .pdata 起点/长度/分块、函数体常量、调用链和数据表 lea 目标
# 交叉确证。
#
# 结果高度一致：26 个目标的函数长度与 .pdata 分块全部与 4.6.1 逐项相同，代码按簇平移。
#   CFixedPoint 算术簇          +0x9040（Sqrt 单独 +0x8D30）
#   ApplyModifierMult 簇        +0xD50
#   变量效果簇                  +0x7810
#   NShipUtil / 三上限 / 军力   +0x5F00
#   外交权重                    +0x40B0
#   ShipSize / ModifierValue    +0x7290
#   access_var_pointer          +0x4A40
#   cvars_get                   +0xCB0
#   cvars_set / cvars_findget   +0x3BF0
#   cfp_getvalue                +0xCE0
#   ship_size_of                +0xEF0
#
# 数据段统一 +0xD030（指令地址与目标 RVA 均复核）：
#   kClassTableHull   0x2A44D04（lea @ 0x00BBC74D）
#   kClassTableShield 0x2A44D7C（lea @ 0x00BBCF8C）
#   kClassTableArmor  0x2A44D40（lea @ 0x00BBD9BE）
#   kModMetaPtrRva    0x2A42D50（mov r15,[rip+...] @ 0x00E49AA4）
#
# 每个目标的完整候选淘汰、调用点与数据目标证据见：
#   ../_analysis/relocate462/findings.json
#   ../_analysis/relocate462/REPORT.md
# ---------------------------------------------------------------------------
RVA_462: dict[str, int] = {
    "ship_size_modifier_id": 0x00E4BE70,
    "galaxy_build": 0x00B4FC70,
    "galaxy_row": 0x00B505A0,
    "cfx_get_rounded": 0x01D0FBA0,
    "cfx_to_fp15": 0x01D0FAA0,
    "cfx_get_rounded_fp15": 0x01D0FB00,
    "cfx_round_to": 0x01D0FBE0,
    "cfx_atan2": 0x01D0FD00,
    "cfx_sqrt": 0x01D0C0C0,
    "cfx_safe_sqrt": 0x01D10030,
    "apply_mul_cfx": 0x00403CC0,
    "apply_mul_fp15": 0x00403E00,
    "var_multiply": 0x018F42D0,
    "var_add": 0x018F3860,
    "mpe15": 0x00BB5970,
    "mpe7": 0x00BB5AE0,
    "hull_max": 0x00BBC2A0,
    "shield_max": 0x00BBCB20,
    "armor_max": 0x00BBD510,
    "damage_per_day": 0x00BBF5B0,
    "diplo_weight": 0x0091C240,
    "ship_size_max_hp": 0x00E4B3A0,
    "access_var_pointer": 0x00B06C90,
    "cvars_get": 0x00297070,
    "cvars_set": 0x008924F0,
    "cfp_getvalue": 0x003E5350,
    "cvars_findget": 0x008923B0,
    "ship_size_of": 0x003B02F0,
    "modifier_value": 0x00E49A80,
}

EVIDENCE_462: dict[str, str] = {
    "ship_size_modifier_id": "Linux 4.6:3939806 CShipSize::GetModifierValue 通用与专属双查找，FNV1a 缺项 0x25f。Win 462 E49AD9/E49B37/E49B4D：RCX=size, EDX=type, EAX=专属类型，E49AF4 扫描类型。E4BE70..E4BF41 叶函数无 .pdata，+AA8/+AB4 映射表，E4BF27 缺项 0x25f。",
    "galaxy_build": "Linux 4.6:2863476 BuildHyperlaneDistances，双三角表 -100000/65535，逐行 ParallelFor，末尾 nearest bypass。Win 462 .pdata B4FC70..B50005，2E534F/98CD25/A15249: RDX=GameState+378，RCX 未用，void。B4FCE1/B4FD21 指向 2A7DA98/2A7DAC8。",
    "galaxy_row": "Linux 4.6:2863476 NThreadUtil::ParallelFor<CUpdateNonInitializedWithPathfind>。Win 462 .pdata B505A0..B507DE，唯一 B4FEFA 调用：RCX=五指针闭包，R8D=行长，RDX/R9 原样转发。B508AC 跳过非 -100000；B50F3B/54 系统+65C/650，B50F5B/FE5 边+8/+10，B51320 步长20。",
    "cfx_get_rounded":
        "16B 序言全 .text 唯一命中；候选无 .pdata（叶子，与 4.6.1 一致）。体形 0x1D0FBA0 起为 mov rax,[rcx] / lea rcx,[rax-0xC350] / test+js"
        "/ lea rcx,[rax+0xC350] / movabs 0x29F16B11C6D1E109 / imul / sar 0xE / ret，正是 GetRounded 的 ±50000 后除 100000。旧"
        "CFixedPoint 邻簇整体 +0x9040，cfx_to_fp15 与 get_rounded_fp15 的相对间距仍为 +0x60/+0xA0。",
    "cfx_to_fp15":
        "16B 序言唯一命中；叶子无 .pdata。体内保留 movabs 0x29F16B11C6D1E109、imul 0x186A0、shl 0xF，与 CFixedPoint→fp15 归约一致；与"
        "get_rounded_fp15 相距 0x60、与 get_rounded 相距 0x100，和 4.6.1 的簇内布局逐项相同，簇平移 +0x9040。",
    "cfx_get_rounded_fp15":
        "16B 序言唯一命中；叶子无 .pdata。体内有 and edx,0x7FFF、sar 0xF、上界 0xA7C5AC47、下界 0xFFFFFFFF583A53B9、shl 0xF，正是 4.6 加入饱和钳位后的"
        "fp15 取整体；与 cfx_to_fp15 的 0x60 间距、与 cfx_get_rounded 的 0xA0 间距均不变。",
    "cfx_round_to":
        "该序言有 26 处；不用首命中，按 .pdata 起点长度 282（与 4.6.1 相同）锁定 0x1D0FBE0。体内保留 0x53E2D6238DA3、0x186A0、0x30D40 的拆分取整常量；与"
        "cfx_get_rounded 相距 0x40，簇平移 +0x9040。",
    "cfx_atan2":
        "序言唯一命中；.pdata 仍切成 8 / 543 / 9 / 250 = 810 字节四块，与 4.6.1 逐块相同。体内命中 0x132CB、0x39863、0x53E2D6238DA3、0xB504F333 等"
        "Atan2 标志常量；CFixedPoint 邻簇整体 +0x9040，且与 cfx_safe_sqrt 的间距仍为 0x330。",
    "cfx_sqrt":
        "序言唯一命中；.pdata 起点长度 686，与 4.6.1 完全相同。体内保留 0xB504F333 平方安全界、0x3E8 收敛容差、0x186A0 定标；cfx_safe_sqrt"
        "体内两次调用本地址（0x1D10078、0x1D101D4），身份由被调用点反向确证。",
    "cfx_safe_sqrt":
        "该序言有 7 处；本候选同时满足 .pdata 长度 573（与 4.6.1 相同）、体内两次 call 0x1D0C0C0（已确证 Sqrt）、保留 0x2710 / 0xB504F333 / 0xB2D05E00"
        "的缩放与安全域常量。其余 6 个同形命中均不具备这组组合，簇平移 +0x9040。",
    "apply_mul_cfx":
        "序言唯一命中；.pdata 仍是 76 + 88 + 153 = 317 字节三块，与 4.6.1 逐块相同。体内有 r9d=0x7FFFFFFF"
        "守卫、0x186A0、0xB504F333、0x29F16B11C6D1E109，并在 0x403D02 读取 0x2A42D50（与 modifier_value 同一元数据指针）；与 apply_mul_fp15"
        "紧邻 +0x140，整体 +0xD50。",
    "apply_mul_fp15":
        "序言唯一命中；.pdata 单块 222 字节，与 4.6.1 相同；紧邻 apply_mul_cfx 之后 +0x140。体内仍内联 CFixedPoint→fp15"
        "归约（0x29F16B11C6D1E109、0x186A0、shl 15），并在 0x403E40 读取 0x2A42D50 元数据指针。",
    "var_multiply":
        "该序言有 5 处；按 .pdata 长度 683 与完整 token 链锁定 0x18F42D0：体内依次 call"
        "0xB06C90(access_var_pointer)、0x8923B0(cvars_findget)、0x3E5350(cfp_getvalue)、0x8924F0(cvars_set)，并有独占串"
        "multiply_variable: variable %s is not set... 位于 0x26CE940；与 4.6.1 的调用序列逐项同序，整体 +0x7810。",
    "var_add":
        "该序言有 5 处；按 .pdata 长度 233 与 token 链锁定 0x18F3860：体内 call 0xB06C90、0x8923B0、0x3E5350、0x8924F0，和 var_multiply"
        "共用同一组 helper，写回点在 cvars_set；与乘法版相隔 0xA70，整体 +0x7810。",
    "mpe15":
        "该序言与 mpe7 共享（2 处）；按 .pdata 长度 356 取 0xBB5970，并与 mpe7 的 341 字节相邻 +0x170。体内用 and 0x7FFF / and 0x8000 / add"
        "0x8000（fp15 编码），两次 call 0xBB5C40（log2 辅助）；与 4.6.1 的 fp15 形状一致，整体 +0x5F00。",
    "mpe7":
        "同一序言的第二处；按 .pdata 长度 341 取 0xBB5AE0，与 mpe15 相邻 +0x170。体内用 and 0x7F / and 0x80（fp7 编码），两次 call 0xBB5D10（fp7"
        "log2 辅助），与 mpe15 的编码分工交叉确证；整体 +0x5F00。",
    "hull_max":
        "三上限共享序言（19 处）；按 .pdata 长度 2171 锁定 0xBBC2A0，r9d 保留 0x20/0x21，体内调用 0x3B02F0(ship_size_of) 与"
        "0xE49A80(modifier_value)。0xBBC74D 的 lea rax,[rip+...] 解出 0x2A44D04，随后 lea rax,[rax+rbx*4] / mov"
        "r8d,[rax]，即船级表；整体 +0x5F00，数据 +0xD030。",
    "shield_max":
        "三上限共享序言；按 .pdata 长度 2535 锁定 0xBBCB20，r9d 同时命中 0x30/0x31 与条件船级对 0x1D4/0x1D5，体内调用 ship_size_of 0x3B02F0 与"
        "modifier_value 0xE49A80。0xBBCF8C 的 lea 解出 0x2A44D7C 船级表；整体 +0x5F00，数据 +0xD030。",
    "armor_max":
        "三上限共享序言；按 .pdata 长度 2295 锁定 0xBBD510，r9d 同时命中 0x26/0x27 与条件船级对 0x1D2/0x1D3，体内调用 ship_size_of 0x3B02F0 与"
        "modifier_value 0xE49A80。0xBBD9BE 的 lea 解出 0x2A44D40 船级表；整体 +0x5F00，数据 +0xD030。",
    "damage_per_day":
        "该序言有 136 处；按 .pdata 长度 3721 且紧跟三上限函数锁定 0xBBF5B0。体内 r9d 序列完整命中 0x3C/0x43/0x170/0x44/0x1DF/0x1DE/0x23F，且多处调用"
        "ship_size_of 0x3B02F0 与 modifier_value 0xE49A80；与 4.6.1 的 7/7 序列一致，整体 +0x5F00。",
    "diplo_weight":
        "序言唯一命中；.pdata 仍为 43 + 74 + 524 + 5 + 20 = 666 字节五块，与 4.6.1 逐块相同。体内 0x91C2F3 / 0x91C3B4 分别读取 0x3397458 /"
        "0x3397450 两个相距 8 字节的全局，符合 DIPLOMACY_WEIGHT_POP_BASE/HAPPINESS 的 NDefines thunk 布局；整体 +0x40B0。",
    "ship_size_max_hp":
        "该序言有 337 处；按 .pdata 长度 2172 唯一锁定 0xE4B3A0。体内三条独占报错串全部 xref 到本函数：'%s upgrade size %s not found in"
        "database.'（0xE4B690）、\"use_ai_design_role_from: invalid ship size...\"（0xE4B74E）、'invalid component"
        "set...'（0xE4B92A）；并三次 call 0x297070(cvars_get)。整体 +0x7290。",
    "access_var_pointer":
        "该序言有 3 处；本候选 0xB06C90 是 var_multiply 0x18F4353 与 var_add 0x18F38E0 的首个 helper 调用目标，.pdata 长度 234 与 4.6.1"
        "相同；体内仍引用 local_ 前缀常量（0x2AD97C4 等）。身份由两个调用者反向确证，整体 +0x4A40。",
    "cvars_get":
        "该序言有 38 处；候选 0x297070 是唯一同时满足 .pdata 长度 217（与 4.6.1 相同）且处于旧地址近邻簇的命中，体内保留 hash/比较调用对（0x1D06850 /"
        "0x21F00B0）与桶查找形状；该 helper 当前只验签、不参与 4.6 变量链，整体 +0xCB0。",
    "cvars_set":
        "序言唯一命中；.pdata 长度 97，与 4.6.1 相同。var_multiply 在 0x18F455E、var_add 在 0x18F392C 直接 call 本地址；体内 Emplace 调用"
        "0x892B80，且与 cvars_findget 相距 0x140（旧版同距）。整体 +0x3BF0。",
    "cfp_getvalue":
        "序言唯一命中；.pdata 长度 2077，与 4.6.1 相同。var_multiply 0x18F44AB 与 var_add 0x18F3916 以 this+0x298 路径调用本地址；体内保留大"
        "switch 变量类型分派，整体 +0xCE0。",
    "cvars_findget":
        "序言唯一命中；.pdata 长度 166。var_multiply 0x18F4491 与 var_add 0x18F38FC 的读值 call 均指向本地址；与 cvars_set 相距 0x140，与 4.6.1"
        "相同。整体 +0x3BF0。",
    "ship_size_of":
        "该序言有 5 处；按 .pdata 长度 69 取 0x3B02F0，且 hull/shield/armor 三上限函数与 damage 均直接 call"
        "本地址（0xBBC5E9/0xBBCE7B/0xBBD85B/0xBBF938 等），身份由四个调用者反向确证；整体 +0xEF0。",
    "modifier_value":
        "该序言有 1374 处；按 .pdata 长度 312 取 0xE49A80，且被 hull/shield/armor/damage 多处直接调用。0xE49AA4 的 mov r15,[rip+...] 解出"
        "0x2A42D50，随后仍是 type*0xB0+0xA8 元数据位掩码；apply_mul_cfx/fp15 读取同一指针，三方互证。整体 +0x7290，数据 +0xD030。",
}
UNRESOLVED: list[tuple[str, str, str]] = [
    ("cfx_safe_sqrt_int", "CFixedPoint::SafeSqrt(long long)  —— **已判定：Windows 侧无对应代码，非缺口**",
     "**结论（有证据，不是推测）**：MSVC 不生成这个重载，所以 Linux 那条 INPUT_GUARD 在 Windows 上没有可挂的对象。"
     "定位过程：Linux 侧 SafeSqrt(long long) 的**唯一**真实调用点是 MTTHModifyNumber 的 case 0xf（脚本 sqrt 运算符），"
     "该分支前面有一句独占报错串 `script_value/MTTH/weight field: Cannot square root a number that is negative at %s`。"
     "按该串在 Windows dump 里检索 -> **唯一命中 FUN_14033fd20**（= Windows 的 MTTHModifyNumber，176 行 switch）。"
     "读它的 case 0xf："
     "`if (-1 < (longlong)*param_1) { puVar4 = FUN_141b4c600(param_1,&local_20); *param_1 = *puVar4; return 1; }` "
     "—— 它**直接把 param_1（一个 CFixedPoint*）的地址**传给 SafeSqrt(CFixedPoint const&)，"
     "**没有 `p * 100000` 这一步**。"
     "原因：case 0xf 里 param_1 本来就是定点格式的 CFixedPoint*，值已经在格式内，"
     "所以编译器直接用引用重载，不需要「整数 -> 定点」的换算 —— 那个 p*100000 压根不生成。"
     "**对照表**：Linux `SafeSqrt(param_9)` 实参是整数 long（所以重载里有 p*100000 溢出点）；"
     "Windows `FUN_141b4c600(param_1, ...)` 实参是指针（无该步）。"
     "**另外**：case 0xf 自己已有负值检查（负 -> 报错返回，不计算），"
     "所以 Linux 那个 INPUT_GUARD 要防的场景，游戏在本路径上已自行防护。"
     "**而真正的 sqrt 求值路径已被覆盖**：FUN_141b4c600 就是已装的 cfx_safe_sqrt 钩子（含 x<0 判定）。"
     "附：我试过的其他定位手段都失败，一并留档 ——"
     "(a) 精确签名搜「0x2710 + 0xb504f333 + 0x16a09e666 三件套」全库仅 1 处（真函数本身），无内联副本；"
     "(b) 按 SafeSqrt 的 6 个调用点逐个反汇编，无一是 p*100000 形态；"
     "(c) 用 80 字节窗口搜出的 3 个「疑似内联点」经读体确认是 x*x 乘法辅助函数（假阳性）。"),
]

# ---------------------------------------------------------------------------
# 辅助函数：只解析地址（同样做序言签名校验），不装钩子
#
# 这四个是变量系统 EXACT 的前提：要能在**调用原函数之前**读回变量当前值，
# 才能复算饱和结果并与游戏写回值比对。
# ---------------------------------------------------------------------------
HELPERS: list[tuple[str, str, int, str]] = [
    ("ship_size_modifier_id", "CShipSize modifier mapping", 0x00E4BE70, ""),
    (
        "access_var_pointer",
        "AccessVariablePointer(CEventScope&, CString const&)",
        0x009F99B0,
        "【4.5.3 重定位】掩码字节全等，唯一命中；.pdata 起点 size=205 与旧 205 相同。位移 +0x1BC0，"
        "从 var_multiply 的调用点读出。体内先建字符串 \"local_\" 再 "
        "FUN_141b2f670(name, len, 0, \"local_\", 6)（= 拼前缀判断），"
        "随后按 CEventScope 是否已绑定分别走 FUN_1403965c0/FUN_140396a90/FUN_140392020 —— "
        "与 Linux AccessVariablePointer 的三分支同构。ABI：longlong fn(scope, name)。",
    ),
    (
        "cvars_get",
        "CVariables::GetVariable(CString const&) const",
        0x002272C0,
        "【4.5.3 重定位】掩码字节全等，唯一命中；.pdata 起点 size=217 与旧 217 相同。位移 -0xD0，"
        "从 var_multiply 的调用点读出（实参是 vars+8，所以它接的是 CVariables 的哈希表头）。"
        "体内 FUN_141b430e0(0, name, len) 算哈希，`(uVar3 & uVar5)*0x40 + *(param_1+8)` 定位桶，"
        "再 memcmp 比名字；**返回条目指针**，条目 +0x38 就是 CFixedPoint 值。"
        "调用方读 `*(longlong *)(entry + 0x38)` —— 这一条直接给出了变量值的存放偏移。"
        "ABI：longlong* fn(vars, out_slot, name)，返回 out_slot。",
    ),
    (
        "cvars_set",
        "CVariables::SetVariable(CString const&, CFixedPoint)",
        0x007AC110,
        "【4.5.3 重定位】掩码字节全等，唯一命中；.pdata 起点 size=108 与旧 108 相同。位移 +0x1300，"
        "从 var_multiply 的调用点读出。体内 FUN_1407ab940(vars+8, &entry, hash, name, &value)，"
        "当 `local_10 == '\\0'`（条目已存在）时写 `*(entry + 0x38) = value` —— "
        "与 cvars_get 的读偏移 0x38 **互为印证**。ABI：void fn(vars, name, value)。",
    ),
    (
        "cfp_getvalue",
        "CFixedPointVariableValue::GetValue(CEventScope&) const",
        0x0034DF70,
        "【4.5.3 重定位】字节相似度 0.988（有几处立即数/偏移变了，所以整段字节比对失配）。Ghidra 在 4.5.3 上把 0x34DF70 认成函数起点、函数长度 1470 与 4.5.2 完全相同，反编译语义相似度 0.9968。**身份由调用点确证**：新 var_multiply(0x177C660) 的第 8 个 call 目标就是 0x34DF70，与 4.5.2 里 var_multiply 第 8 个 call 目标 0x34D500 位置完全对应；同函数另外 9 个 call 目标也逐个对上（access_var_pointer / cvars_get x2 / cvars_set / …）。.pdata 起点。位移 +0xA70，"
        "从 var_multiply 的调用点读出（实参是 this+0xf0，MSVC 把该值成员排在 0xf0；"
        "Linux 是 0xe8）。体内按变量值类型分派后把 CFixedPoint 写进 out 槽。"
        "ABI：longlong* fn(this+0xf0, out_slot, scope)，返回 out_slot。",
    ),
    (
        "cvars_findget",
        "CPdxUnorderedMap<CString,CFixedPoint>::FindGet(CString const&) const",
        0x0088D120,
        "【4.6 新增】读变量值的新帮手（token 键控哈希表）。判据：var_multiply/var_add 的读值 call"
        "（0x018E9001 / 0x018E846C）与 4.5.3 的 cvars_get 位置对应；写回 0x0088D260 体内 Emplace 后写 entry+0x10，"
        "与 FindGet 读 +0x10 互证。ABI（_analysis/relocate46/dis_mul46.txt 调用点 0x018E9001）："
        "longlong* fn(container=rcx, out=rdx, token=r8d)，返回指针，CFixedPoint 值在返回指针处（游戏读 [rax]）。",
    ),
    (
        "ship_size_of",
        "CShipSize* —— 从 CBaseDesignImplementation 取当前成长阶段的船体尺寸",
        0x0030F330,
        "【4.5.3 重定位】掩码字节全等，唯一命中；.pdata 起点 size=69 与旧 69 相同。位移 +0x9A0，"
        "**护盾/装甲/船体上限做忠实重算的前提。**三个上限函数体内都是 "
        "`lVar9 = FUN_14030e990(param_2)` 然后把这个返回值当 CShipSize 传给 "
        "GetModifierValue —— 所以它就是 Linux 的 "
        "`stage = GetCurrentGrowthStage(design); size = *(stage + 8)` 两步的合并体："
        "体内 `lVar2 = (**(code**)(*param_1 + 0x10))()` 虚调用拿阶段对象，"
        "再按 `*(param_1 + 0x52c)` 这个成长阶段下标从 `*(lVar2 + 0x20)` 的 0x110 步长数组里取"
        "（越界则回落到第 0 个），取出的 `+8` 字段就是 CShipSize。"
        "注意它同时覆盖了 Linux 的 GetCurrentGrowthStage + 解引用，**不需要**再单独定位后者。"
        "ABI：void* fn(const void* design) —— 单参数，返回值在 rax。",
    ),
    (
        "modifier_value",
        "CShipSize::GetModifierValue(CModifier const&, ModifierType) const",
        0x00D2F160,
        "【4.5.3 重定位】掩码字节全等，唯一命中；.pdata 起点 size=312 与旧 312 相同；与 ship_size_max_hp 位移同为 +0x5390，互为旁证。，"
        "**重算链的取值原语。**三个上限函数体内反复出现 "
        "`FUN_140d29dd0(size, &out, mods, type)`，type 就是 ModifierType "
        "（hull 0x1e/0x1f、shield 0x2e/0x2f、armor 0x24/0x25）。"
        "体内：按 `*(mods + 0x1c)` 的条目数线性扫 `*(mods + 0x10)` 的 type 数组，"
        "命中后取 `*(mods + 0x38) + i*0x10` 的值；"
        "若该 type 的位掩码 `(*(DAT_142814390 + type*0xb0 + 0xa8) >> 5 & 1)` 置位，"
        "则把结果夹进 [0, 100000]（负数→0，>1.0→1.0）；"
        "随后再对 `FUN_140d2c080(size, type)` 查一次「该尺寸的同类修正」并**相加**，"
        "写进 `*param_2` 返回。"
        "**与 Linux 的差异**：Linux 版是 3 参数返回值在 rax，Windows 是 4 参数 sret "
        "（第 2 参数是 out 槽）—— 按 Windows 机器码定签名，不照抄 Linux。"
        "ABI：longlong* fn(const void* size /*rcx*/, longlong* out /*rdx*/, "
        "const void* mods /*r8*/, int type /*r9d*/)，返回 out。",
    ),
]

HEADER_TEMPLATE = """\
// ===========================================================================
//  自动生成，不要手改 —— 由 tools/gen_targets_win.py 产出
//
//  来源二进制 : {exe}
//  文件大小   : {size} 字节
//  PE TimeDateStamp : 0x{ts:08X}
//  ImageBase  : 0x{ib:x}
//  生成时间   : {when}
//  确证目标   : {found}/{total}（另有 {unresolved} 个尚未定位）
//
//  与 Linux 侧的根本差别
//  ---------------------
//  Windows 的 stellaris.exe 没有 PDB、只导出 110 个符号、没有任何 C++ 符号，
//  所以**不能**像 Linux 那样按 mangled 名 dlsym。这里换成：
//
//      RVA（静态分析确证） + 序言字节签名（运行时校验）
//
//  运行时先比对签名，不匹配就停用该目标并写日志 —— 不盲目读写内存。
//  每个目标的形状证据见 tools/gen_targets_win.py 里的 CONFIRMED 表。
// ===========================================================================
#ifndef SATFIX_WIN_TARGETS_GENERATED_HPP
#define SATFIX_WIN_TARGETS_GENERATED_HPP

#include <cstdint>

#define SATFIX_WIN_EXE_TIMESTAMP 0x{ts:08X}u
#define SATFIX_WIN_IMAGE_BASE    0x{ib:x}ull
#define SATFIX_WIN_SIG_LEN       {siglen}
#define SATFIX_WIN_FOUND         "{found}/{total}"
#define SATFIX_WIN_UNRESOLVED    {unresolved}

namespace satfix_win {{

enum Strategy : uint8_t {{
  kExact      = 0,   ///< 有精确饱和参考实现，可逐位比对、可替换
  kInputGuard = 1,   ///< 危险在输入域：先把输入夹到安全域再调原函数
  kObserve    = 2,   ///< 只判定"是否进入危险域"，只记日志
  kDisabled   = 3,   ///< 地址已确证但 ABI 未确认 -> 拒绝安装（安全失败）
}};

struct Target {{
  const char*     key;
  const char*     desc;
  uint32_t        rva;        ///< 相对 ImageBase
  const uint8_t*  sig;        ///< 序言签名（SATFIX_WIN_SIG_LEN 字节）
  uint8_t         strategy;
  const char*     evidence;   ///< 形状证据（怎么确证的）
}};

/// 只解析地址、不装钩子的辅助函数。
struct Helper {{
  const char*     key;
  const char*     desc;
  uint32_t        rva;
  const uint8_t*  sig;
  const char*     evidence;
}};

{arrays}

inline const Target kTargets[] = {{
{rows}
}};

inline constexpr int kTargetCount = sizeof(kTargets) / sizeof(kTargets[0]);

/// 尚未定位的目标 —— **只放一行短摘要**，给启动日志用。
///
/// 为什么不放完整证据：这些证据动辄几百字（含反编译片段、证伪过程），
/// 早先直接塞进这里，结果启动日志被刷成 4000 行上限，把真正有用的
/// 「hooked …」行挤掉了。完整证据在 tools/gen_targets_win.py 的
/// UNRESOLVED 里，要看证据去那里看；辅助函数的证据在 HELPERS 里。
inline const char* const kUnresolved[] = {{
{unresolved_rows}
}};

inline constexpr int kUnresolvedCount = sizeof(kUnresolved) / sizeof(kUnresolved[0]);

/// 辅助函数：只解析地址，不装钩子。
///
/// 用途：var_add / var_multiply 要做 EXACT，必须能**读回变量的当前值**再复算饱和加法/乘法。
/// 这四个就是那条路径。它们同样带序言签名，游戏更新后会被校验挡下。
inline const Helper kHelpers[] = {{
{helper_rows}
}};

inline constexpr int kHelperCount = sizeof(kHelpers) / sizeof(kHelpers[0]);

inline const Helper kGalaxyHooks[] = {{
{galaxy_rows}
}};

}}  // namespace satfix_win

#endif  // SATFIX_WIN_TARGETS_GENERATED_HPP
"""


def read_sig(pe: "pefile.PE", rva: int, n: int = SIG_LEN) -> list[int]:
    off = pe.get_offset_from_rva(rva)
    return list(pe.__data__[off:off + n])


def c_bytes(bs: list[int]) -> str:
    return ", ".join(f"0x{b:02x}" for b in bs)


def c_str(s: str) -> str:
    out = s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")
    return '"' + out + '"'


def build(exe: Path) -> str:
    pe = pefile.PE(str(exe), fast_load=True)
    ts = pe.FILE_HEADER.TimeDateStamp
    ib = pe.OPTIONAL_HEADER.ImageBase

    arrays = []
    rows = []
    for key, desc, rva, strat, ev in CONFIRMED:
        rva = RVA_46.get(key, rva)
        rva = RVA_461.get(key, rva)
        rva = RVA_462.get(key, rva)
        ev = EVIDENCE_462.get(key, "") + EVIDENCE_461.get(key, "") + EVIDENCE_46.get(key, "") + ev
        sig = read_sig(pe, rva)
        arrays.append(f"inline const uint8_t kSig_{key}[SATFIX_WIN_SIG_LEN] = "
                      f"{{ {c_bytes(sig)} }};")
        rows.append(
            f"    {{{c_str(key)}, {c_str(desc)}, 0x{rva:08x}u, kSig_{key}, "
            f"{STRAT_ENUM[strat]}, {c_str(ev)}}},"
        )

    unresolved_rows = [f"    {c_str(f'{t[0]}  —  {t[1]}')}," for t in UNRESOLVED]

    helper_rows = []
    for key, desc, rva, ev in HELPERS:
        rva = RVA_46.get(key, rva)
        rva = RVA_461.get(key, rva)
        rva = RVA_462.get(key, rva)
        ev = EVIDENCE_462.get(key, "") + EVIDENCE_461.get(key, "") + EVIDENCE_46.get(key, "") + ev
        sig = read_sig(pe, rva)
        arrays.append(f"inline const uint8_t kSig_{key}[SATFIX_WIN_SIG_LEN] = "
                      f"{{ {c_bytes(sig)} }};")
        helper_rows.append(
            f"    {{{c_str(key)}, {c_str(desc)}, 0x{rva:08x}u, kSig_{key}, {c_str(ev)}}},")

    def performance_row(key: str) -> str:
        rva = RVA_462[key]
        arrays.append(f"inline const uint8_t kSig_{key}[SATFIX_WIN_SIG_LEN] = "
                      f"{{ {c_bytes(read_sig(pe, rva))} }};")
        return f'{{"{key}", "Performance", 0x{rva:08x}u, kSig_{key}, {c_str(EVIDENCE_462[key])}}}'

    def group(*keys: str) -> str:
        return "\n".join("    " + performance_row(key) + "," for key in keys)

    import datetime
    return HEADER_TEMPLATE.format(
        galaxy_rows=group("galaxy_build", "galaxy_row"),
        exe=str(exe),
        size=exe.stat().st_size,
        ts=ts,
        ib=ib,
        when=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        siglen=SIG_LEN,
        found=len(CONFIRMED),
        total=len(CONFIRMED) + len(UNRESOLVED),
        unresolved=len(UNRESOLVED),
        arrays="\n".join(arrays),
        rows="\n".join(rows),
        helper_rows="\n".join(helper_rows),
        unresolved_rows="\n".join(unresolved_rows),
    )


STRAT_ENUM = {
    "EXACT": "kExact",
    "INPUT_GUARD": "kInputGuard",
    "OBSERVE": "kObserve",
    "DISABLED": "kDisabled",
}


def cmd_check(exe: Path, header: Path) -> int:
    """校验头文件里的 RVA/签名是否仍与目标 exe 匹配。"""
    if not header.is_file():
        print(f"没有可比对的头文件: {header}", file=sys.stderr)
        return 1
    text = header.read_text(encoding="utf-8")
    pe = pefile.PE(str(exe), fast_load=True)

    ts = pe.FILE_HEADER.TimeDateStamp
    m = re.search(r"SATFIX_WIN_EXE_TIMESTAMP 0x([0-9A-Fa-f]+)u", text)
    if m and int(m.group(1), 16) != ts:
        print(f"PE 时间戳不匹配: 头文件 0x{int(m.group(1), 16):08X} vs exe 0x{ts:08X}")
        print("  -> 游戏更新过。需要重新确证 RVA 后重新生成。")
        return 1

    # 解析每个目标的 rva 与签名数组
    sigs: dict[str, list[int]] = {}
    for mm in re.finditer(r"kSig_(\w+)\[SATFIX_WIN_SIG_LEN\] = \{ ([^}]*) \};", text):
        sigs[mm.group(1)] = [int(x, 16) for x in mm.group(2).split(",")]

    bad = 0
    for mm in re.finditer(
        r'\{\s*"(\w+)",\s*"[^"]*",\s*0x([0-9a-f]+)u,\s*kSig_(\w+),\s*k(\w+),', text
    ):
        key, rva_hex, signame = mm.group(1), mm.group(2), mm.group(3)
        rva = int(rva_hex, 16)
        want = sigs.get(signame)
        if want is None:
            print(f"  {key}: 找不到签名数组 kSig_{signame}")
            bad += 1
            continue
        got = read_sig(pe, rva, len(want))
        if got != want:
            print(f"  {key}: RVA 0x{rva:08x} 的序言签名不匹配")
            print(f"      期望 {' '.join(f'{b:02x}' for b in want)}")
            print(f"      实际 {' '.join(f'{b:02x}' for b in got)}")
            bad += 1
        else:
            print(f"  {key}: RVA 0x{rva:08x} 签名一致（{len(want)} 字节）")

    # 辅助函数行没有策略字段，单独校验，避免 --check 漏掉 helpers。
    for mm in re.finditer(
        r'\{\s*"(\w+)",\s*"[^"]*",\s*0x([0-9a-f]+)u,\s*kSig_(\w+),\s*"', text
    ):
        key, rva_hex, signame = mm.group(1), mm.group(2), mm.group(3)
        rva = int(rva_hex, 16)
        want = sigs.get(signame)
        if want is None:
            print(f"  helper {key}: 找不到签名数组 kSig_{signame}")
            bad += 1
            continue
        got = read_sig(pe, rva, len(want))
        if got != want:
            print(f"  helper {key}: RVA 0x{rva:08x} 的序言签名不匹配")
            bad += 1
        else:
            print(f"  helper {key}: RVA 0x{rva:08x} 签名一致（{len(want)} 字节）")

    if bad:
        print(f"\n{bad} 个目标不再匹配 -> 游戏更新后必须重新确证。")
        return 1
    print("\n全部目标签名一致。")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    here = Path(__file__).resolve().parent
    ap.add_argument("--exe", type=Path, default=Path(DEFAULT_EXE))
    ap.add_argument("--out", type=Path, default=here.parent / "src" / "satfix_targets_win.generated.hpp")
    ap.add_argument("--check", action="store_true", help="只校验，不写文件")
    args = ap.parse_args()

    if not args.exe.is_file():
        sys.exit(f"找不到 exe: {args.exe}")

    if args.check:
        return cmd_check(args.exe, args.out)

    text = build(args.exe)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(text, encoding="utf-8")
    print(f"已写入 {args.out}")
    print(f"  确证 {len(CONFIRMED)} 个目标 + {len(HELPERS)} 个辅助函数，未定位 {len(UNRESOLVED)} 个")
    return 0


if __name__ == "__main__":
    sys.exit(main())

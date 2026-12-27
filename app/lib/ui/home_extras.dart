import 'dart:async';
import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

import '../app_settings.dart';
import '../core/core_controller.dart';
import '../core/models.dart';
import '../l10n/app_localizations.dart';
import 'format.dart';
import 'widgets.dart';

/// Curated fallback list so the Quick Switcher editor works cleanly even
/// before a Mozilla account is signed in (or while offline).
const _fallbackQuickCountries = <(String, String)>[
  ('US', 'United States'),
  ('DE', 'Germany'),
  ('NL', 'Netherlands'),
  ('GB', 'United Kingdom'),
  ('FR', 'France'),
  ('CH', 'Switzerland'),
  ('SE', 'Sweden'),
  ('FI', 'Finland'),
  ('CA', 'Canada'),
  ('JP', 'Japan'),
  ('SG', 'Singapore'),
  ('AT', 'Austria'),
  ('IT', 'Italy'),
  ('ES', 'Spain'),
  ('PL', 'Poland'),
  ('NO', 'Norway'),
  ('DK', 'Denmark'),
  ('BE', 'Belgium'),
];

const _brandPurple = Color(0xFF9B7BFF);

/// Small green-tinted glass badge shown on the WARP location card.
class FreeNoAdsBadge extends StatelessWidget {
  const FreeNoAdsBadge({super.key});

  @override
  Widget build(BuildContext context) {
    final fa = Localizations.localeOf(context).languageCode == 'fa';
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 3.5),
      decoration: BoxDecoration(
        color: const Color(0xFF1F7A4D).withValues(alpha: 0.28),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(
          color: const Color(0xFF39D98A).withValues(alpha: 0.45),
          width: 0.8,
        ),
      ),
      child: Text(
        fa ? 'رایگان · بدون تبلیغ' : 'Free · No Ads',
        style: Theme.of(context).textTheme.labelSmall?.copyWith(
          color: const Color(0xFF6EF2B1),
          fontWeight: FontWeight.w600,
          fontSize: 11,
        ),
      ),
    );
  }
}

/// Live elapsed session clock shown beside the ping and protocol pills while
/// connected (`02:14` or `1:02:14`).
class SessionTimerPill extends StatefulWidget {
  const SessionTimerPill({
    super.key,
    required this.active,
    required this.background,
    required this.border,
    required this.textColor,
    required this.mutedColor,
  });

  final bool active;
  final Color background;
  final Color border;
  final Color textColor;
  final Color mutedColor;

  @override
  State<SessionTimerPill> createState() => _SessionTimerPillState();
}

class _SessionTimerPillState extends State<SessionTimerPill> {
  DateTime? _startedAt;
  Timer? _timer;

  @override
  void initState() {
    super.initState();
    if (widget.active) _start();
  }

  @override
  void didUpdateWidget(covariant SessionTimerPill oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.active && !oldWidget.active) {
      _start();
    } else if (!widget.active && oldWidget.active) {
      _stop();
    }
  }

  void _start() {
    _startedAt ??= DateTime.now();
    _timer?.cancel();
    _timer = Timer.periodic(const Duration(seconds: 1), (_) {
      if (mounted) setState(() {});
    });
  }

  void _stop() {
    _timer?.cancel();
    _timer = null;
    _startedAt = null;
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  static String _fmt(Duration d) {
    final hours = d.inHours;
    final mins = (d.inMinutes % 60).toString().padLeft(2, '0');
    final secs = (d.inSeconds % 60).toString().padLeft(2, '0');
    return hours > 0 ? '$hours:$mins:$secs' : '$mins:$secs';
  }

  @override
  Widget build(BuildContext context) {
    final elapsed = _startedAt == null
        ? Duration.zero
        : DateTime.now().difference(_startedAt!);
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 5),
      decoration: ShapeDecoration(
        color: widget.background,
        shape: StadiumBorder(side: BorderSide(color: widget.border)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(Icons.schedule_rounded, size: 12, color: widget.mutedColor),
          const SizedBox(width: 4),
          Text(
            ltr(_fmt(elapsed)),
            style: Theme.of(context).textTheme.labelMedium?.copyWith(
              color: widget.textColor,
              fontWeight: FontWeight.w600,
              fontSize: 12,
            ),
          ),
        ],
      ),
    );
  }
}

/// Customizable row of quick server chips (`WARP`, `US`, `DE`, `AI Server`, ...)
/// with an inline edit button opening [showQuickServersEditor].
class QuickSwitcherRow extends StatefulWidget {
  const QuickSwitcherRow({
    super.key,
    required this.core,
    required this.settings,
    required this.status,
    required this.cardColor,
    required this.borderColor,
    required this.textColor,
    required this.mutedColor,
    this.onNeedAccount,
  });

  final CoreController core;
  final AppSettings settings;
  final CoreStatus status;
  final Color cardColor;
  final Color borderColor;
  final Color textColor;
  final Color mutedColor;
  final VoidCallback? onNeedAccount;

  @override
  State<QuickSwitcherRow> createState() => _QuickSwitcherRowState();
}

class _QuickSwitcherRowState extends State<QuickSwitcherRow> {
  String? _busyCode;

  bool _isSelected(String code) {
    final upper = code.toUpperCase();
    final st = widget.status;
    if (st.psiphonChosen) return upper == psiphonPlace;
    if (upper == psiphonPlace) return false;
    final onWarp =
        st.warpOnly || (st.totalAccounts == 0 && st.warpAvailable);
    if (upper == warpPlace) return onWarp;
    if (onWarp) return false;
    final sel = st.selection.trim().toUpperCase();
    if (sel.isNotEmpty) return sel == upper;
    return st.exit?.countryCode.trim().toUpperCase() == upper;
  }

  Future<void> _select(String code) async {
    final upper = code.toUpperCase();
    if (_busyCode != null || _isSelected(upper)) return;
    if (upper != warpPlace &&
        upper != psiphonPlace &&
        widget.status.totalAccounts == 0) {
      widget.onNeedAccount?.call();
      return;
    }
    setState(() => _busyCode = upper);
    final arg = upper == warpPlace
        ? 'warp'
        : upper == psiphonPlace
        ? 'psiphon'
        : upper;
    await runShowingErrors(context, () => widget.core.setLocation(arg));
    if (mounted) setState(() => _busyCode = null);
  }

  @override
  Widget build(BuildContext context) {
    final fa = Localizations.localeOf(context).languageCode == 'fa';
    return ListenableBuilder(
      listenable: widget.settings,
      builder: (context, _) {
        final items = [
          for (final c in widget.settings.quickServers)
            if (c.toUpperCase() != psiphonPlace ||
                widget.status.psiphonAvailable)
              c,
        ];
        return Center(
          child: Row(
            textDirection: TextDirection.ltr,
            mainAxisAlignment: MainAxisAlignment.center,
            mainAxisSize: MainAxisSize.min,
            children: [
              Flexible(
                child: SingleChildScrollView(
                  scrollDirection: Axis.horizontal,
                  padding: const EdgeInsets.symmetric(horizontal: 2),
                  child: Row(
                    textDirection: TextDirection.ltr,
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      for (var i = 0; i < items.length; i++) ...[
                        if (i > 0) const SizedBox(width: 6),
                        _QuickChip(
                          code: items[i],
                          selected: _isSelected(items[i]),
                          busy: _busyCode == items[i].toUpperCase(),
                          cardColor: widget.cardColor,
                          borderColor: widget.borderColor,
                          textColor: widget.textColor,
                          onTap: () => _select(items[i]),
                        ),
                      ],
                    ],
                  ),
                ),
              ),
              if (items.isNotEmpty) const SizedBox(width: 6),
              Tooltip(
                message: fa
                    ? 'شخصی‌سازی سرورهای سریع'
                    : 'Customize quick servers',
                child: Material(
                  color: Colors.transparent,
                  child: InkWell(
                    borderRadius: BorderRadius.circular(18),
                    onTap: () => showQuickServersEditor(
                      context,
                      core: widget.core,
                      settings: widget.settings,
                    ),
                    child: Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 8,
                        vertical: 5.5,
                      ),
                      decoration: BoxDecoration(
                        color: widget.cardColor,
                        borderRadius: BorderRadius.circular(18),
                        border: Border.all(color: widget.borderColor),
                      ),
                      child: Icon(
                        Icons.tune_rounded,
                        size: 14,
                        color: widget.mutedColor,
                      ),
                    ),
                  ),
                ),
              ),
            ],
          ),
        );
      },
    );
  }
}

class _QuickChip extends StatelessWidget {
  const _QuickChip({
    required this.code,
    required this.selected,
    required this.busy,
    required this.cardColor,
    required this.borderColor,
    required this.textColor,
    required this.onTap,
  });

  final String code;
  final bool selected;
  final bool busy;
  final Color cardColor;
  final Color borderColor;
  final Color textColor;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final upper = code.toUpperCase();
    final isWarp = upper == warpPlace;
    final isPsiphon = upper == psiphonPlace;
    final isSpecial = isWarp || isPsiphon;
    final gradient = isWarp
        ? const LinearGradient(colors: [_brandPurple, warpOrange])
        : isPsiphon
        ? const LinearGradient(colors: [Color(0xFF8B5CF6), Color(0xFFEC4899)])
        : const LinearGradient(colors: [_brandPurple, Color(0xFF6A5AE0)]);

    final inner = Container(
      padding: EdgeInsets.symmetric(
        horizontal: isSpecial ? 9 : 8,
        vertical: 5,
      ),
      decoration: BoxDecoration(
        color: selected
            ? (isSpecial
                  ? const Color(0xFF231F36)
                  : _brandPurple.withValues(alpha: 0.18))
            : cardColor,
        borderRadius: BorderRadius.circular(18),
        border: selected ? null : Border.all(color: borderColor),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          if (busy)
            const SizedBox.square(
              dimension: 11,
              child: CircularProgressIndicator(strokeWidth: 1.7),
            )
          else if (!isWarp)
            CountryFlag(code: upper, width: 15),
          if (busy || !isWarp) const SizedBox(width: 4),
          Text(
            ltr(isPsiphon ? 'AI Server' : upper),
            style: Theme.of(context).textTheme.labelMedium?.copyWith(
              color: selected ? Colors.white : textColor,
              fontWeight: selected ? FontWeight.w700 : FontWeight.w600,
              fontSize: 11.5,
            ),
          ),
        ],
      ),
    );

    return Material(
      color: Colors.transparent,
      child: InkWell(
        borderRadius: BorderRadius.circular(20),
        onTap: onTap,
        child: selected
            ? Container(
                padding: const EdgeInsets.all(1.3),
                decoration: BoxDecoration(
                  gradient: gradient,
                  borderRadius: BorderRadius.circular(20),
                  boxShadow: [
                    BoxShadow(
                      color: (isWarp ? warpOrange : _brandPurple).withValues(
                        alpha: 0.25,
                      ),
                      blurRadius: 10,
                    ),
                  ],
                ),
                child: inner,
              )
            : inner,
      ),
    );
  }
}

/// Modal sheet letting the user customize which shortcuts appear in the Home
/// screen's Quick Switcher row (up to [AppSettings.maxQuickServers]).
Future<void> showQuickServersEditor(
  BuildContext context, {
  required CoreController core,
  required AppSettings settings,
}) => showModalBottomSheet<void>(
  context: context,
  isScrollControlled: true,
  backgroundColor: const Color(0xFF15182B),
  shape: const RoundedRectangleBorder(
    borderRadius: BorderRadius.vertical(top: Radius.circular(24)),
  ),
  builder: (_) => _QuickServersEditorSheet(core: core, settings: settings),
);

class _QuickServersEditorSheet extends StatefulWidget {
  const _QuickServersEditorSheet({
    required this.core,
    required this.settings,
  });

  final CoreController core;
  final AppSettings settings;

  @override
  State<_QuickServersEditorSheet> createState() =>
      _QuickServersEditorSheetState();
}

class _QuickServersEditorSheetState extends State<_QuickServersEditorSheet> {
  String _query = '';
  List<(String, String)> _options = [
    (warpPlace, 'WARP'),
    (psiphonPlace, 'AI Server'),
    ..._fallbackQuickCountries,
  ];
  bool _loading = true;

  @override
  void initState() {
    super.initState();
    unawaited(_loadLocations());
  }

  Future<void> _loadLocations() async {
    try {
      final list = await widget.core.call((api) => api.locations());
      if (!mounted) return;
      final merged = <(String, String)>[
        (warpPlace, 'WARP'),
        if (widget.core.status?.psiphonAvailable ?? false)
          (psiphonPlace, 'AI Server'),
      ];
      final seen = <String>{warpPlace, psiphonPlace};
      for (final loc in list.locations) {
        final code = loc.code.trim().toUpperCase();
        if (code.isNotEmpty && seen.add(code)) {
          merged.add((code, loc.name));
        }
      }
      for (final entry in _fallbackQuickCountries) {
        if (seen.add(entry.$1)) merged.add(entry);
      }
      setState(() {
        _options = merged;
        _loading = false;
      });
    } on Object {
      if (mounted) setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final fa = Localizations.localeOf(context).languageCode == 'fa';
    final q = foldForSearch(_query);
    return SafeArea(
      child: DraggableScrollableSheet(
        expand: false,
        initialChildSize: 0.72,
        minChildSize: 0.45,
        maxChildSize: 0.9,
        builder: (context, controller) => ListenableBuilder(
          listenable: widget.settings,
          builder: (context, _) {
            final selected = widget.settings.quickServers;
            final seen = {for (final o in _options) o.$1.toUpperCase()};
            final allOptions = <(String, String)>[
              ..._options,
              for (final s in selected)
                if (!seen.contains(s.toUpperCase())) (s.toUpperCase(), s.toUpperCase()),
            ];
            final filtered = allOptions.where((item) {
              if (q.isEmpty) return true;
              final localized = item.$1 == warpPlace
                  ? 'WARP'
                  : locationName(l, item.$1, item.$2);
              return foldForSearch(item.$1).contains(q) ||
                  foldForSearch(item.$2).contains(q) ||
                  foldForSearch(localized).contains(q);
            }).toList();

            return Padding(
              padding: EdgeInsets.fromLTRB(
                16,
                10,
                16,
                MediaQuery.viewInsetsOf(context).bottom + 12,
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Center(
                    child: Container(
                      width: 38,
                      height: 4,
                      decoration: BoxDecoration(
                        color: Colors.white.withValues(alpha: 0.22),
                        borderRadius: BorderRadius.circular(2),
                      ),
                    ),
                  ),
                  const SizedBox(height: 14),
                  Row(
                    children: [
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              fa ? 'سرورهای سریع صفحه‌ی اصلی' : 'Quick Switcher Servers',
                              style: Theme.of(context).textTheme.titleMedium
                                  ?.copyWith(
                                    color: Colors.white,
                                    fontWeight: FontWeight.w700,
                                  ),
                            ),
                            const SizedBox(height: 2),
                            Text(
                              fa
                                  ? '${selected.length} از ${AppSettings.maxQuickServers} مورد انتخاب شده'
                                  : '${selected.length} of ${AppSettings.maxQuickServers} selected',
                              style: Theme.of(context).textTheme.bodySmall
                                  ?.copyWith(color: const Color(0xFFA0A6C4)),
                            ),
                          ],
                        ),
                      ),
                      TextButton(
                        onPressed: () => widget.settings.update(
                          quickServers: List<String>.of(
                            AppSettings.defaultQuickServers,
                          ),
                        ),
                        child: Text(fa ? 'پیش‌فرض' : 'Reset'),
                      ),
                    ],
                  ),
                  const SizedBox(height: 10),
                  TextField(
                    onChanged: (v) => setState(() => _query = v),
                    style: const TextStyle(color: Colors.white),
                    decoration: InputDecoration(
                      prefixIcon: const Icon(Icons.search_rounded, size: 20),
                      hintText: fa ? 'جستجوی کشور...' : 'Search country...',
                      filled: true,
                      fillColor: Colors.white.withValues(alpha: 0.06),
                      border: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(14),
                        borderSide: BorderSide.none,
                      ),
                      contentPadding: const EdgeInsets.symmetric(
                        horizontal: 12,
                        vertical: 10,
                      ),
                    ),
                  ),
                  if (_loading) ...[
                    const SizedBox(height: 8),
                    const LinearProgressIndicator(minHeight: 2),
                  ],
                  const SizedBox(height: 8),
                  Expanded(
                    child: ListView.separated(
                      controller: controller,
                      itemCount: filtered.length,
                      separatorBuilder: (_, _) => Divider(
                        height: 1,
                        color: Colors.white.withValues(alpha: 0.06),
                      ),
                      itemBuilder: (context, index) {
                        final item = filtered[index];
                        final code = item.$1.toUpperCase();
                        final name = code == warpPlace
                            ? l.warp
                            : locationName(l, code, item.$2);
                        final pinned = selected.any(
                          (c) => c.toUpperCase() == code,
                        );
                        final full =
                            !pinned &&
                            selected.length >= AppSettings.maxQuickServers;
                        return ListTile(
                          dense: true,
                          contentPadding: const EdgeInsets.symmetric(
                            horizontal: 4,
                            vertical: 2,
                          ),
                          leading: CountryFlag(code: code, width: 28),
                          title: Text(
                            name,
                            style: TextStyle(
                              color: full ? Colors.white38 : Colors.white,
                              fontWeight: pinned
                                  ? FontWeight.w700
                                  : FontWeight.w500,
                            ),
                          ),
                          subtitle: Text(
                            ltr(code),
                            style: const TextStyle(
                              color: Color(0xFF8C92B0),
                              fontSize: 11,
                            ),
                          ),
                          trailing: Icon(
                            pinned
                                ? Icons.star_rounded
                                : Icons.star_outline_rounded,
                            color: pinned
                                ? warpOrange
                                : (full ? Colors.white24 : Colors.white54),
                          ),
                          onTap: full
                              ? () => ScaffoldMessenger.of(context).showSnackBar(
                                  SnackBar(
                                    content: Text(
                                      fa
                                          ? 'حداکثر ${AppSettings.maxQuickServers} سرور می‌توانید انتخاب کنید.'
                                          : 'Maximum ${AppSettings.maxQuickServers} quick servers.',
                                    ),
                                  ),
                                )
                              : () => widget.settings.toggleQuickServer(code),
                        );
                      },
                    ),
                  ),
                ],
              ),
            );
          },
        ),
      ),
    );
  }
}

/// Sleek frosted-glass Live Speed card showing Download/Upload throughput and
/// a glowing purple-to-orange sparkline graph.
class LiveTrafficCard extends StatefulWidget {
  const LiveTrafficCard({
    super.key,
    required this.traffic,
    required this.connected,
    required this.cardColor,
    required this.borderColor,
    required this.textColor,
    required this.mutedColor,
    this.onTap,
    this.compact = false,
  });

  final Traffic? traffic;
  final bool connected;
  final Color cardColor;
  final Color borderColor;
  final Color textColor;
  final Color mutedColor;
  final VoidCallback? onTap;
  final bool compact;

  @override
  State<LiveTrafficCard> createState() => _LiveTrafficCardState();
}

class _LiveTrafficCardState extends State<LiveTrafficCard> {
  static const _maxSamples = 28;
  final List<double> _samples = List<double>.filled(_maxSamples, 0, growable: true);
  Timer? _timer;

  @override
  void initState() {
    super.initState();
    _timer = Timer.periodic(const Duration(seconds: 1), (_) => _record());
  }

  void _record() {
    if (!mounted) return;
    final rate = widget.connected
        ? ((widget.traffic?.downRate ?? 0) + (widget.traffic?.upRate ?? 0))
              .toDouble()
        : 0.0;
    setState(() {
      _samples.add(rate);
      if (_samples.length > _maxSamples) _samples.removeAt(0);
    });
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final fa = Localizations.localeOf(context).languageCode == 'fa';
    final downRate = widget.connected ? (widget.traffic?.downRate ?? 0) : 0;
    final upRate = widget.connected ? (widget.traffic?.upRate ?? 0) : 0;
    final theme = Theme.of(context);
    return Material(
      color: widget.cardColor,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(20),
        side: BorderSide(color: widget.borderColor),
      ),
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        onTap: widget.onTap,
        child: Padding(
          padding: EdgeInsets.fromLTRB(
            widget.compact ? 14 : 16,
            widget.compact ? 10 : 12,
            widget.compact ? 14 : 16,
            widget.compact ? 8 : 9,
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            mainAxisSize: MainAxisSize.min,
            children: [
              Row(
                children: [
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          fa ? 'دانلود' : 'Download',
                          style: theme.textTheme.labelSmall?.copyWith(
                            color: _brandPurple,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                        const SizedBox(height: 3),
                        Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            const Icon(
                              Icons.arrow_downward_rounded,
                              size: 16,
                              color: _brandPurple,
                            ),
                            const SizedBox(width: 4),
                            Flexible(
                              child: Text(
                                formatRate(downRate),
                                style: (widget.compact
                                        ? theme.textTheme.titleSmall
                                        : theme.textTheme.titleMedium)
                                    ?.copyWith(
                                      color: widget.textColor,
                                      fontWeight: FontWeight.w700,
                                    ),
                                overflow: TextOverflow.ellipsis,
                              ),
                            ),
                          ],
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          fa ? 'آپلود' : 'Upload',
                          style: theme.textTheme.labelSmall?.copyWith(
                            color: warpOrange,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                        const SizedBox(height: 3),
                        Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            const Icon(
                              Icons.arrow_upward_rounded,
                              size: 16,
                              color: warpOrange,
                            ),
                            const SizedBox(width: 4),
                            Flexible(
                              child: Text(
                                formatRate(upRate),
                                style: (widget.compact
                                        ? theme.textTheme.titleSmall
                                        : theme.textTheme.titleMedium)
                                    ?.copyWith(
                                      color: widget.textColor,
                                      fontWeight: FontWeight.w700,
                                    ),
                                overflow: TextOverflow.ellipsis,
                              ),
                            ),
                          ],
                        ),
                      ],
                    ),
                  ),
                ],
              ),
              SizedBox(height: widget.compact ? 6 : 8),
              SizedBox(
                height: widget.compact ? 24 : 28,
                child: CustomPaint(
                  painter: _SparklinePainter(_samples),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _SparklinePainter extends CustomPainter {
  _SparklinePainter(this.samples);

  final List<double> samples;

  @override
  void paint(Canvas canvas, Size size) {
    if (samples.length < 2 || size.width <= 0 || size.height <= 0) return;
    final maxVal = math.max(samples.reduce(math.max), 1024.0);
    final path = Path();
    final stepX = size.width / (samples.length - 1);
    Offset pointAt(int i) {
      final norm = (samples[i] / maxVal).clamp(0.0, 1.0);
      final y = size.height - 3 - norm * (size.height - 6);
      return Offset(i * stepX, y);
    }

    final first = pointAt(0);
    path.moveTo(first.dx, first.dy);
    for (var i = 1; i < samples.length; i++) {
      final prev = pointAt(i - 1);
      final cur = pointAt(i);
      final cx = (prev.dx + cur.dx) / 2;
      path.cubicTo(cx, prev.dy, cx, cur.dy, cur.dx, cur.dy);
    }

    final fillPath = Path.from(path)
      ..lineTo(size.width, size.height)
      ..lineTo(0, size.height)
      ..close();

    final fillPaint = Paint()
      ..shader = LinearGradient(
        begin: Alignment.centerLeft,
        end: Alignment.centerRight,
        colors: [
          _brandPurple.withValues(alpha: 0.16),
          warpOrange.withValues(alpha: 0.22),
        ],
      ).createShader(Rect.fromLTWH(0, 0, size.width, size.height));
    canvas.drawPath(fillPath, fillPaint);

    final linePaint = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 2.1
      ..strokeCap = StrokeCap.round
      ..shader = const LinearGradient(
        begin: Alignment.centerLeft,
        end: Alignment.centerRight,
        colors: [_brandPurple, Color(0xFFE07AA8), warpOrange],
      ).createShader(Rect.fromLTWH(0, 0, size.width, size.height));
    canvas.drawPath(path, linePaint);
  }

  @override
  bool shouldRepaint(covariant _SparklinePainter oldDelegate) => true;
}

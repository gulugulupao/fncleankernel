/* fncleankernel 前端 · 零依赖 */
(function () {
  'use strict';
  // v1.7.8：统一网关前缀。网关把 /app/fncleankernel 下的请求转发到 unix socket，
  // 服务端会剥掉前缀；前端所有 API 请求必须带同一前缀才能命中路由。
  var BASE = '/app/fncleankernel';
  // v1.7：老版 Android WebView（飞牛 App 内置浏览器）没有 Promise.prototype.finally，
  // 一旦调用就抛 TypeError，导致 .finally 里的按钮状态恢复永远不执行 —— 表现就是
  // 「点一次安全自检/扫描/清理后按钮永久变灰，再点没反应」。补一个标准 polyfill。
  if (typeof Promise !== 'undefined' && !Promise.prototype.finally) {
    Promise.prototype.finally = function (onFinally) {
      var P = this.constructor;
      return this.then(
        function (v) { return P.resolve(onFinally()).then(function () { return v; }); },
        function (e) { return P.resolve(onFinally()).then(function () { throw e; }); }
      );
    };
  }
  var $ = function (id) { return document.getElementById(id); };
  var lastScan = null;

  function mb(kb) {
    if (!kb && kb !== 0) return '—';
    return kb >= 1024 * 1024
      ? (kb / 1024 / 1024).toFixed(2) + ' GB'
      : Math.round(kb / 1024) + ' MB';
  }
  function bytesText(n) {
    n = Number(n) || 0;
    if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB';
    if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
    if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
    return n + ' B';
  }
  function pill(cls, txt) {
    var e = $('pill-status');
    e.className = 'pill ' + (cls || '');
    e.textContent = txt;
  }
  // v1.8.5：底部居中轻量提示，默认显示 3.5 秒后自动消失。
  var toastTimer = null;
  function showToast(title, sub, ms) {
    var t = $('kc-toast');
    if (!t) return;
    t.innerHTML = '<span class="kc-toast-title">' + esc(title) + '</span>' +
      (sub ? '<span class="kc-toast-sub">' + esc(sub) + '</span>' : '');
    t.hidden = false;
    // 强制回流后再加 show，保证淡入动画生效
    void t.offsetWidth;
    t.className = 'kc-toast show';
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () {
      t.className = 'kc-toast';
      setTimeout(function () { t.hidden = true; }, 200);
    }, ms || 3500);
  }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"]/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c];
    });
  }
  function findItem(id) {
    var list = (lastScan && lastScan.cache_items) || [];
    for (var i = 0; i < list.length; i++) {
      if (list[i].id === id) return list[i];
    }
    return null;
  }

  function renderDevice(R, sshOverride) {
    var d = R.device || {};
    var parts = [];
    // v1.7.4：允许传入实时 SSH 状态覆盖扫描缓存，避免用户开了 SSH 后横幅不消失
    var s = sshOverride || R.ssh || {};
    // 只显示设备自己声明的事实：hostname / fnOS / 内核版本。
    // 机型名（d.model_name）不在界面显示——后端照常采集并写入诊断包，
    // 排障时从诊断包读机型，页面只对普通访问者隐藏。
    if (d.hostname) parts.push('<span>设备 <b>' + esc(d.hostname) + '</b></span>');
    if (d.fnos) parts.push('<span>fnOS <b>' + esc(d.fnos) + '</b></span>');
    if (d.kernel) parts.push('<span>内核 <b>' + esc(d.kernel) + '</b></span>');
    // SSH 恒 True 时不占位置，未开启才提示（横幅有完整说明）
    if (s.ok === false) parts.push('<span class="dev-warn">SSH 未开启</span>');
    $('devbar').innerHTML = parts.join('') || '<span>设备信息不可用</span>';

    var banner = $('ssh-banner');
    if (s.ok === false) {
      banner.hidden = false;
      $('ssh-banner-text').textContent = s.hint ||
        '请在 飞牛 OS「设置 → 终端/SSH」中手动开启 SSH，以便清理异常时能从电脑远程进入设备排障。清理本身不依赖 SSH。';
    } else {
      banner.hidden = true;
    }
  }

  /* ===== A1 系统盘空间构成 ===== */
  function renderBreakdown(R) {
    var b = R.breakdown || {};
    var rows = b.rows || [];
    var total = Number(b.total_kb) || 0;
    if (!total) {
      $('breakdown-bar').innerHTML = '<div class="empty">未读取到空间构成</div>';
      return;
    }
    var usr = 0, varKb = 0, other = 0;
    for (var i = 0; i < rows.length; i++) {
      var k = Number(rows[i].kb) || 0;
      if (rows[i].path === '/usr') usr += k;
      else if (rows[i].path === '/var') varKb += k;
      else other += k;
    }
    // v1.6.2：free 必须用引擎从 df 读到的 avail_kb，不能用 total - du 之和。
    // du 统计的是文件逻辑占用，btrfs 的块分配/稀疏文件会让它远大于 df 的实际
    // 可用量；此前在真机上 du 合计 6.12G/总 6.15G，算出"可用 27MB"，而 df
    // 真实可用 1.48G，构成条显示几乎满、误导用户。
    var free = Number(b.avail_kb);
    if (!isFinite(free) || free < 0) free = Math.max(0, total - usr - varKb - other);
    if (free > total) free = total;
    var duSum = usr + varKb + other;
    // 条形宽度：free 用 df 真值；du 三段按比例缩放到"已用"额度(total-free)，
    // 保证四段相加恰好 100%（否则 du 之和 + free 会超过 total 导致溢出）。
    var usedReal = Math.max(0, total - free);
    var scale = duSum > 0 ? usedReal / duSum : 0;
    function seg(cls, kb, name, widthKb) {
      return '<div class="seg ' + cls + '" style="width:' +
        (Math.max(0, widthKb) / total * 100).toFixed(2) + '%" title="' +
        esc(name) + ' ' + mb(kb) + '"></div>';
    }
    $('breakdown-bar').innerHTML =
      seg('seg-usr', usr, '/usr 系统本体', usr * scale) +
      seg('seg-var', varKb, '/var 日志与缓存', varKb * scale) +
      seg('seg-other', other, '其它系统目录', other * scale) +
      seg('seg-free', free, '可用空间', free);
    $('bar-label').innerHTML = '系统盘共 <b>' + mb(total) + '</b> · 已用 <b>' +
      mb(usedReal) + '</b> · 可用 <b>' + mb(free) + '</b>。其中 <b>/usr 占 ' +
      mb(usr) + '</b>（按文件计），是系统本体，任何清理项都不会动它。';
    $('breakdown-legend').innerHTML =
      '<span class="legend-item"><i class="swatch seg-usr"></i>/usr ' + mb(usr) + '</span>' +
      '<span class="legend-item"><i class="swatch seg-var"></i>/var ' + mb(varKb) + '</span>' +
      '<span class="legend-item"><i class="swatch seg-other"></i>其它 ' + mb(other) + '</span>' +
      '<span class="legend-item"><i class="swatch seg-free"></i>可用 ' + mb(free) + '（df 实测）</span>';
  }

  /* ===== A2 更新前预检 ===== */
  function renderPrecheck(R) {
    var p = R.precheck || {};
    var list = p.items || [];
    $('precheck-list').innerHTML = list.map(function (x) {
      return '<div class="checkrow' + (x.ok ? '' : ' bad') + '">' +
        '<span class="ck">' + (x.ok ? '通过' : '留意') + '</span>' +
        '<span class="cl">' + esc(x.label) + '</span>' +
        '<span class="cv">' + esc(x.value) + '</span>' +
        '<span class="ch">' + esc(x.hint) + '</span></div>';
    }).join('');
    var pp = $('precheck-pill');
    pp.className = 'pill ' + (p.ok ? 'ok' : 'warn');
    pp.textContent = p.advice || '检查中';
  }

  /* ===== 清理项逐项勾选 ===== */
  function cacheItemHtml(o) {
    var cls = 'cacheitem' + (o.disabled ? ' muted' : (o.checked ? ' checked' : ''));
    var tag = o.core ? '<span class="tag tag-new">核心功能</span>'
      : (o.disabled ? '<span class="tag tag-info">只读体检</span>'
        : (o.risk === 'mid' ? '<span class="tag tag-mid">需确认</span>'
          : (o.risk === 'info' ? '<span class="tag tag-info">提示</span>'
            : '<span class="tag tag-low">低风险</span>')));
    return '<label class="' + cls + '" data-id="' + esc(o.id) + '">' +
      '<input type="checkbox" value="' + esc(o.id) + '"' +
      (o.checked ? ' checked' : '') + (o.disabled ? ' disabled' : '') + '>' +
      '<span class="c-body">' +
      '<span class="c-name">' + esc(o.name) + ' ' + tag + '</span>' +
      '<span class="c-desc">' + esc(o.desc) + '</span>' +
      '</span>' +
      '<span class="c-size' + (o.disabled ? ' muted' : '') + '">' +
      '<b>' + esc(o.size) + '</b><small>' + esc(o.label) + '</small></span>' +
      '</label>';
  }

  function selectedItems() {
    var out = [];
    var boxes = document.querySelectorAll('#cachelist input[type="checkbox"]');
    for (var i = 0; i < boxes.length; i++) {
      if (boxes[i].checked && !boxes[i].disabled) out.push(boxes[i].value);
    }
    return out;
  }

  function itemLabel(id) {
    if (id === 'old_kernel') return '旧内核及配套包';
    var x = findItem(id);
    return x ? x.name : id;
  }

  // v1.8.1：底部提示与确认弹窗按【实际内核包数量】动态生成。
  // 引擎侧 do_kernel 只在 purge_list 非空时为真，无旧内核时跳过 update-grub；
  // 文案必须与之一致，否则"0 个包"还提示"强制执行"会误导用户。
  function hasKernelWork(sel) {
    if (sel.indexOf('old_kernel') < 0) return false;
    var pl = (lastScan && lastScan.purge_list) || [];
    return pl.length > 0;
  }
  function actionNote(sel) {
    return hasKernelWork(sel)
      ? '清理结束后会强制执行 update-grub'
      : '本次不涉及内核，不会刷新引导菜单';
  }

  function updateSelection() {
    var sel = selectedItems();
    var total = 0, volTotal = 0;
    var items = (lastScan && lastScan.cache_items) || [];
    var skipLabels = ['内存占用', '未发现', '不可用'];
    for (var i = 0; i < items.length; i++) {
      if (sel.indexOf(items[i].id) >= 0 && items[i].actionable !== false &&
          skipLabels.indexOf(items[i].label) < 0) {
        var b = Number(items[i].bytes) || 0;
        // 数据卷项单独统计，绝不混入「系统盘可回收」预估
        if (items[i].scope === 'vol1') volTotal += b;
        else total += b;
      }
    }
    var cards = document.querySelectorAll('#cachelist .cacheitem');
    for (var j = 0; j < cards.length; j++) {
      var box = cards[j].querySelector('input');
      if (box && box.checked && !box.disabled) cards[j].classList.add('checked');
      else cards[j].classList.remove('checked');
    }
    var purgeN = ((lastScan && lastScan.purge_list) || []).length;
    var hasWork = purgeN > 0 || total > 0 || volTotal > 0;
    var eb = $('empty-banner');
    if (!hasWork) {
      eb.hidden = false;
      eb.innerHTML = '<b>系统盘现在很干净。</b> 没有可安全删除的旧内核，' +
        '可清理缓存也是 0，这次打开只做体检即可，不必再点清理。' +
        '上次清理结果见下方「历史记录」。';
    } else {
      eb.hidden = true;
    }
    $('cache-total').innerHTML = '已选 <b>' + sel.length + '</b> 项 · ' +
      '预计可回收系统盘空间 <b>' + bytesText(total) + '</b>' +
      (volTotal > 0 ? '　·　另有数据卷 <b>' + bytesText(volTotal) +
        '</b>（不计入系统盘）' : '');
    $('btn-clean').disabled = sel.length === 0 || !hasWork;
    $('action-note').textContent = actionNote(sel);
  }

  function renderCache(R) {
    var pl = R.purge_list || [];
    var sel = R.selected || ['old_kernel', 'apt_cache'];
    var html = cacheItemHtml({
      id: 'old_kernel', name: '旧内核及配套包', core: true,
      desc: pl.length
        ? '将清理 ' + pl.length + ' 个包；当前运行内核与最新版本内核始终保留，清理前做 apt 预演与实引导断言。'
        : '当前没有可安全删除的旧内核，勾选也不会产生任何删除动作。',
      size: pl.length + ' 个包', label: '待清理',
      checked: sel.indexOf('old_kernel') >= 0, disabled: false, risk: 'low'
    });
    var items = R.cache_items || [];
    var volHeader = false;
    var readonly = [];
    for (var i = 0; i < items.length; i++) {
      var x = items[i];
      // 只读 / 无内容项不再占主列表一整行，收进「体检详情」折叠；
      // 条件满足（例如邮件重新堆积、journal 改为持久化）时会自动回到主列表。
      if (x.actionable === false) {
        readonly.push('<div class="readonly-item" title="' + esc(x.desc) + '">' +
          '<b>' + esc(x.name) + '</b>' +
          '<span>' + esc(String(x.desc).slice(0, 58)) + '…</span>' +
          '<span class="ro-size">' + esc(x.size_str) + '</span></div>');
        continue;
      }
      if (x.scope === 'vol1' && !volHeader) {
        html += '<div class="group-hd">数据卷 · 释放的是数据盘，不影响系统盘可用量</div>';
        volHeader = true;
      }
      html += cacheItemHtml({
        id: x.id, name: x.name, desc: x.desc, size: x.size_str, label: x.label,
        checked: !!x.default && sel.indexOf(x.id) >= 0,
        disabled: false, risk: x.risk
      });
    }
    $('cachelist').innerHTML = html;
    var rf = $('readonly-fold');
    if (readonly.length) {
      $('readonly-list').innerHTML = readonly.join('');
      rf.hidden = false;
    } else {
      rf.hidden = true;
    }
    var boxes = document.querySelectorAll('#cachelist input[type="checkbox"]');
    for (var j = 0; j < boxes.length; j++) {
      boxes[j].addEventListener('change', updateSelection);
    }
    updateSelection();
  }

  /* ===== S4 cron 堵源 ===== */
  function renderCronFix(R) {
    var rows = R.cron_source || [];
    var box = $('cronfix');
    if (!rows.length) { box.hidden = true; return; }
    box.hidden = false;
    $('cronfix-txt').innerHTML = '检测到 <b>' + rows.length +
      '</b> 个定时任务仍在往系统邮箱写信（每分钟一次）。' +
      '只清存量过一阵还会涨回来，可以顺手堵住源头。';
    $('cron-rows').textContent = rows.map(function (r) {
      return '[' + r.user + ']  ' + r.line + '\n     →  ' + r.line + ' > /dev/null 2>&1';
    }).join('\n\n');
  }

  /* ===== A3 历史趋势 / S5 上次结果与日志 ===== */
  function loadHistory() {
    fetch(BASE + '/api/history', { cache: 'no-store' })
      .then(function (r) { return r.json(); })
      .then(function (D) {
        var rows = (D.rows || []).slice(-16);
        if (!rows.length) {
          $('history-chart').innerHTML =
            '<div class="empty">还没有清理记录，执行一次清理后这里会出现趋势。</div>';
          $('history-summary').textContent = '累计 0 次清理';
          return;
        }
        var max = 1;
        var sum = 0;
        for (var i = 0; i < rows.length; i++) {
          var k = Math.max(0, Number(rows[i].reclaimed_kb) || 0);
          if (k > max) max = k;
          sum += k;
        }
        $('history-chart').innerHTML = rows.map(function (x) {
          var k = Math.max(0, Number(x.reclaimed_kb) || 0);
          var h = Math.max(3, Math.round(k / max * 62));
          return '<div class="hcol" title="' + esc(x.time) + ' · ' +
            esc(x.status) + ' · 释放 ' + mb(k) + '">' +
            '<div class="hbar' + (k ? '' : ' zero') + '" style="height:' + h + 'px"></div>' +
            '<div class="hcap">' + esc(String(x.time || '').slice(11, 16)) + '</div></div>';
        }).join('');
        $('history-summary').innerHTML = '最近 ' + rows.length +
          ' 次累计释放系统盘 <b>' + mb(sum) + '</b>';
      })
      .catch(function () {
        $('history-chart').innerHTML = '<div class="empty">历史记录读取失败</div>';
      });
  }

  function loadLast() {
    fetch(BASE + '/api/last', { cache: 'no-store' })
      .then(function (r) { return r.json(); })
      .then(function (R) {
        if (!R || !R.time) {
          $('last-result').textContent = '尚无执行记录。';
          return;
        }
        $('last-result').innerHTML = '上次执行：<b>' + esc(R.time) + '</b> · ' +
          esc(R.status_text || R.status) + ' · 系统盘释放 <b>' +
          mb(R.space && R.space.reclaimed_kb) + '</b> · 缓存回收 <b>' +
          bytesText(R.cache && R.cache.reclaimed_bytes) + '</b>';
      })
      .catch(function () { $('last-result').textContent = '上次执行结果读取失败。'; });
  }

  function renderBoot(R) {
    var b = R.bootloader || {};
    var bits = [];
    bits.push('<b>实际引导：</b>' + esc(b.real || '未知'));
    if (b.boot_kernel_path) {
      bits.push('<b>引导内核文件：</b>' + esc(b.boot_kernel_path) +
        ' <span style="color:' + (b.boot_kernel_ok ? '#2b8a3e' : '#c92a2a') + '">' +
        (b.boot_kernel_ok ? '存在' : '缺失') + '</span>');
    }
    bits.push('<b>grub.cfg：</b>' + (b.grub_cfg ? '存在' : '不存在'));
    bits.push('<b>update-grub：</b>' + esc(b.update_grub || '未找到'));
    $('bootinfo').innerHTML = bits.join('<br>');
  }

  function renderScan(R) {
    lastScan = R;
    renderDevice(R);
    renderBoot(R);

    var sp = R.space || {};
    $('s-root').textContent = mb(sp.root_before_kb || sp.root_after_kb);
    $('s-boot').textContent = mb(sp.boot_before_kb || sp.boot_after_kb);
    var d = R.device || {};
    $('s-kernel').textContent = d.kernel || '—';
    var newest = (R.kernels || []).filter(function (k) { return k.is_latest; })[0];
    $('s-latest').textContent = '最新版本 ' + (newest ? newest.version : '—');

    var olds = (R.kernels || []).filter(function (k) { return k.action === 'remove'; });
    // 第 4 张卡改为「更新前建议线」，数值来自真机实测 profile，不写死
    var prof = (R.precheck || {}).profile || {};
    $('s-safe').textContent = prof.safe_kb ? mb(prof.safe_kb) : '1.29 GB';
    $('s-safe').title = '来自真机单次实测，其它机型仅供参考';
    $('s-safe-foot').textContent = prof.peak_kb
      ? '更新峰值参考 ' + mb(prof.peak_kb) : '更新峰值参考 1.11 GB';

    var rows = R.kernels || [];
    if (!rows.length) {
      $('kbody').innerHTML = '<tr><td colspan="6" class="empty">未读取到已安装的内核包</td></tr>';
    } else {
      $('kbody').innerHTML = rows.map(function (k) {
        var tags = '';
        if (k.is_current) tags += '<span class="tag tag-cur">运行中</span>';
        if (k.is_latest) tags += '<span class="tag tag-new">最新</span>';
        if (k.is_meta) tags += '<span class="tag tag-meta">元包</span>';
        if (!tags) tags = '<span style="color:#8b949e">—</span>';
        var hold = k.want === 'hold' ? '<span class="tag tag-hold">hold</span>' : '<span style="color:#8b949e">否</span>';
        var act = k.action === 'remove'
          ? '<span class="act-remove">清理</span>'
          : '<span class="act-keep">保留</span>';
        return '<tr><td class="mono">' + esc(k.pkg) + '</td>' +
          '<td class="mono">' + esc(k.version) + '</td>' +
          '<td>' + tags + '</td><td>' + hold + '</td>' +
          '<td>' + (k.size_kb ? Math.round(k.size_kb / 1024) + ' MB' : '—') + '</td>' +
          '<td>' + act + '</td></tr>';
      }).join('');
    }

    var pl = R.purge_list || [];
    if (!pl.length) {
      $('plan').innerHTML = '<b>清理计划：</b>没有可安全删除的旧内核，当前运行内核与最新版本内核均需保留。';
    } else {
      // 一个旧内核版本 = image + headers + modules 三个包；按 image 数版本，
      // 避免与顶部"发现 N 个旧内核"的口径看起来矛盾。
      var nVer = pl.filter(function (p) { return /^linux-image-\d/.test(p); }).length;
      var verTxt = nVer > 0
        ? nVer + ' 个旧内核版本（共 ' + pl.length + ' 个包：内核镜像 + 头文件 + 模块）'
        : pl.length + ' 个残留包';
      $('plan').innerHTML = '<b>清理计划：' + verTxt + '</b><br><span class="mono">' +
        esc(pl.join('  ')) + '</span>';
    }
    renderCache(R);
    pill('', pl.length ? '发现 ' + olds.length + ' 个旧内核' : '内核已是最新');
  }

  function renderResult(R) {
    $('result-card').hidden = false;
    $('r-time').textContent = R.time || '';
    var st = R.status;
    var bad = ['GRUB_FAILED', 'PURGE_FAILED', 'ERROR', 'UNSAFE_PLAN',
               'HOLD_UNLOCK_FAILED', 'CACHE_FAILED'].indexOf(st) >= 0;
    var mid = ['NO_OLD_KERNEL', 'NO_TARGET', 'CACHE_ONLY'].indexOf(st) >= 0;
    var head = $('r-head');
    head.className = 'result-head' + (bad ? ' bad' : (mid ? ' mid' : ''));
    $('r-title').textContent = R.status_text || st;
    // E4：GRUB 失败覆盖了内核阶段原始状态时，把「原本的结果」显示出来，
    // 避免把「安全中止啥也没删」和「删了内核但引导失败」混为一谈。
    var phase = R.kernel_phase_status || '';
    var PHASE_LABEL = {
      OK: '清理成功', NO_OLD_KERNEL: '无旧内核可清', NO_TARGET: '无目标',
      CACHE_ONLY: '仅缓存清理', UNSAFE_PLAN: '安全中止',
      HOLD_UNLOCK_FAILED: '解锁失败', PURGE_FAILED: '卸载失败',
      ERROR: '引擎异常'
    };
    var phaseTip = (st === 'GRUB_FAILED' && phase && phase !== st)
      ? '（内核阶段：' + (PHASE_LABEL[phase] || phase) +
        '。引导刷新失败不改变这一结果，请先确认 grub.cfg 再决定是否重启。）' : '';
    // v1.6.0：描述必须与引导实际状态一致。此前 ERROR（如请求被拒、
    // 引擎异常）也会显示"引导配置仍已强制刷新"，但 grub.executed=false
    // 时引擎压根没启动、什么都没刷新——红字报错配绿字"已刷新"自相矛盾。
    var grubExec = !!(R.grub && R.grub.executed);
    var desc;
    if (!grubExec && (st === 'ERROR' || st === 'NO_TARGET')) {
      // 请求被拒 / 无任何可执行项：如实说没动系统
      desc = '本次未执行清理，系统文件与引导配置均未改动。';
    } else if (st === 'OK') {
      // v1.8.1：缓存-only 路径 grub.executed=false，不能再写"已强制刷新"
      desc = '选中项已处理完成；保留内核与锁定状态均已复核。' +
        (grubExec ? '引导配置已强制刷新。' : '本次未涉及内核与引导，未刷新引导配置。');
    } else if (bad) {
      desc = grubExec
        ? '详情见下方提示与日志；引导配置已按铁律强制刷新。'
        : '详情见下方提示与日志；本次未刷新引导配置。';
    } else {
      desc = grubExec
        ? '本次没有内核包被删除，但已按要求强制刷新引导配置。'
        : '本次没有内核包被删除，引导配置未刷新。';
    }
    $('r-desc').textContent = desc + phaseTip;
    pill(bad ? 'danger' : (mid ? 'warn' : 'ok'), R.status_text || st);

    var g = R.grub || {};
    var gb = $('r-grub');
    var gok = g.executed && g.rc === 0;
    gb.className = 'grubbox' + (g.executed && !gok ? ' bad' : '');
    // 铁律必须展示，但成功时压成一行；失败才展开完整输出与「请勿重启」
    $('r-grub-text').textContent = g.executed
      ? (gok ? '引导菜单已强制刷新（rc=0）'
             : '刷新失败 rc=' + g.rc + '，请勿立即重启：' +
               String(g.output || '').replace(/\s+/g, ' ').slice(0, 220))
      : (g.note || '本次未执行');

    var ws = R.warnings || [];
    $('r-warn').innerHTML = ws.map(function (w) {
      var danger = /GRUB_FAILED|PURGE_FAILED|请勿立即重启/.test(w);
      return '<div class="warnitem' + (danger ? ' danger' : '') + '">' + esc(w) + '</div>';
    }).join('') || '<div style="color:#8b949e;font-size:12.5px">无警告。</div>';

    // 步骤日志已从结果区移除：用户只看状态 / 空间 / 缓存明细，
    // 完整过程仍在下方「查看完整执行日志」与 /api/log 里可查。
    var sp = R.space || {};
    $('r-space').innerHTML = '系统盘可用：<b>' + mb(sp.root_before_kb) + '</b> → <b>' +
      mb(sp.root_after_kb) + '</b>（释放 ' + mb(sp.reclaimed_kb) + '）　·　/boot 可用：<b>' +
      mb(sp.boot_before_kb) + '</b> → <b>' + mb(sp.boot_after_kb) + '</b>' +
      (sp.low ? '　<span style="color:#d9480f">空间仍偏紧张</span>' : '');

    var ch = R.cache || {};
    var cr = ch.results || [];
    var scopeMap = {};
    (R.cache_items || []).forEach(function (it) {
      if (it.scope) scopeMap[it.id] = it.scope;
    });
    var chtml = '<strong>缓存清理明细</strong>';
    if (!cr.length) {
      chtml += '<div class="cacheline">本次没有勾选可清理的缓存项。</div>';
    } else {
      for (var ci = 0; ci < cr.length; ci++) {
        var x = cr[ci];
        var cbad = (x.rc !== 0 && x.rc !== null);
        chtml += '<div class="cacheline' + (cbad ? ' bad' : '') + '">' +
          esc(x.name) + '：回收 <b>' + bytesText(x.reclaimed_bytes) + '</b>' +
          (scopeMap[x.id] === 'vol1' ? ' <span class="scope-tag">数据卷</span>' : '') +
          (cbad ? '（rc=' + x.rc + '，失败）' : '') +
          (x.detail ? ' · ' + esc(String(x.detail).slice(0, 160)) : '') + '</div>';
      }
      chtml += '<div class="cache-sum">缓存合计回收 ' +
        bytesText(ch.reclaimed_bytes) + '</div>';
    }
    $('r-cache').innerHTML = chtml;

    var log = (R.log || []).slice();
    var po = R.purge && R.purge.output;
    if (po) log.push('---- apt-get 输出 ----', String(po));
    var go = g.output;
    if (go) log.push('---- update-grub 输出 ----', String(go));
    $('r-log').textContent = log.join('\n') || '（无日志）';
    $('result-card').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function scan(force) {
    pill('busy', '扫描中');
    $('btn-scan').disabled = true;
    // E3：「重新扫描」按钮穿透服务端节流与 du 缓存，首屏加载走缓存。
    fetch(BASE + (force ? '/api/scan?force=1' : '/api/scan'), { cache: 'no-store' })
      .then(function (r) { return r.json(); })
      .then(function (R) {
        renderScan(R);
        renderBreakdown(R);
        renderPrecheck(R);
        renderCronFix(R);
        loadHistory();
        loadLast();
        if (R.status === 'ERROR') renderResult(R);
      })
      .catch(function (e) { pill('danger', '扫描失败'); $('plan').textContent = String(e); })
      .finally(function () { $('btn-scan').disabled = false; });
  }

  function clean() {
    var sel = selectedItems();
    if (!sel.length) return;
    var lines = sel.map(function (id) {
      var x = findItem(id);
      return '· ' + itemLabel(id) + (x ? '（' + x.size_str + '）' : '');
    });
    var tail = hasKernelWork(sel)
      ? '当前运行内核与最新版本内核始终保留。\n清理结束后将强制执行 sudo update-grub。'
      : '本次只清缓存，不涉及内核与引导，不会执行 update-grub。';
    if (!window.confirm('即将执行以下 ' + sel.length + ' 项清理：\n\n' +
      lines.join('\n') + '\n\n' + tail + '\n\n确认继续？')) return;
    // 中风险项需要第二次确认
    var risky = sel.filter(function (id) { var x = findItem(id); return x && x.risk === 'mid'; });
    if (risky.length) {
      var names = risky.map(function (id) { return '· ' + itemLabel(id); });
      if (!window.confirm('以下项目需要额外确认：\n\n' + names.join('\n') +
        '\n\n它们会调用系统日志轮转 / 按邮件逐封过滤 / 把第三方应用大日志截断为 0 字节' +
        '（文件保留、不删除），请确认已看过上方每项的说明。\n\n继续？')) return;
    }
    var btn = $('btn-clean');
    btn.disabled = true;
    btn.textContent = '清理中…（约 1–3 分钟）';
    pill('busy', '清理执行中');
    $('action-note').textContent = '正在执行，请勿关闭页面';
    fetch(BASE + '/api/clean', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json',
                 'X-Fnclean-Client': 'web' },
      body: JSON.stringify({ items: sel, confirm: true })
    })
      .then(function (r) { return r.json(); })
      .then(function (R) {
        renderResult(R);
        setTimeout(scan, 1200);
      })
      .catch(function (e) {
        renderResult({ status: 'ERROR', status_text: '请求失败',
          warnings: [String(e)], log: [], grub: { executed: false },
          space: {}, cache: { results: [], reclaimed_bytes: 0 } });
      })
      .finally(function () {
        btn.textContent = '一键清理选中项';
        updateSelection();   // 内部会按当前勾选项恢复底部提示文案
      });
  }

  /* ===== 公众号二维码灯箱（照搬 FnSmartdisk 原版交互 + 键盘可达） ===== */
  var qrModal = $('qrModal');
  function qrOpen() { if (qrModal) qrModal.classList.remove('hidden'); }
  function qrClose() { if (qrModal) qrModal.classList.add('hidden'); }
  var qrTrigger = $('qrTrigger');
  if (qrTrigger) {
    qrTrigger.addEventListener('click', qrOpen);
    qrTrigger.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); qrOpen(); }
    });
  }
  $('qrClose').addEventListener('click', qrClose);
  $('qrBackdrop').addEventListener('click', qrClose);
  if (qrModal) qrModal.addEventListener('click', function (e) {
    if (e.target === qrModal) qrClose();
  });

  /* ===== cron 堵源：自定义弹窗 + 再一层确认 ===== */
  var cronModal = $('cronModal');
  function cronOpen() { if (cronModal) cronModal.classList.remove('hidden'); }
  function cronClose() { if (cronModal) cronModal.classList.add('hidden'); }
  $('btn-cron-fix').addEventListener('click', cronOpen);
  $('cronClose').addEventListener('click', cronClose);
  $('cronCancel').addEventListener('click', cronClose);
  $('cronBackdrop').addEventListener('click', cronClose);
  if (cronModal) cronModal.addEventListener('click', function (e) {
    if (e.target === cronModal) cronClose();
  });
  $('cronConfirm').addEventListener('click', function () {
    var rows = (lastScan && lastScan.cron_source) || [];
    if (!window.confirm('再次确认：将修改 ' + rows.length +
      ' 份定时任务，只补输出重定向，改前自动备份原始配置。\n\n继续？')) return;
    cronClose();
    fetch(BASE + '/api/fix-cron-mail', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json',
                 'X-Fnclean-Client': 'web' },
      body: JSON.stringify({ confirm: true })
    })
      .then(function (r) { return r.json(); })
      .then(function (D) {
        if (D.ok) {
          pill('ok', '已堵住邮件源头');
          $('cronfix-txt').innerHTML = '<b>已修改 ' + (D.changed || []).length +
            ' 份定时任务</b>，原始配置已备份。之后不会再产生新的 Cron 邮件。';
        } else {
          pill('warn', '操作未完全成功');
          $('cronfix-txt').innerHTML = '<b>未完成：</b>' +
            esc((D.warnings || []).join('；') || '未知原因');
        }
        setTimeout(scan, 800);
      })
      .catch(function (e) {
        $('cronfix-txt').textContent = '请求失败：' + e;
      });
  });

  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') { qrClose(); cronClose(); }
  });

  // ===== v1.8.0：一键体检 —— 一次点击，安全检查 + 访问诊断同时出结果 =====
  function checkup() {
    var btn = $('btn-checkup');
    var card = $('checkup-card');
    if (!btn || !card) return;
    btn.disabled = true;
    btn.textContent = '体检中…';
    card.hidden = false;
    $('checkup-verdict').textContent = '正在检查（只读，不改系统）…';
    $('checkup-count').textContent = '';
    $('checkup-icon').textContent = '…';
    card.className = 'card checkup-card';
    $('checkup-sec-badge').textContent = '检查中';
    $('checkup-net-badge').textContent = '检查中';
    $('checkup-sec-list').innerHTML = '';
    $('checkup-net-list').innerHTML = '';
    $('checkup-net-hints').innerHTML = '';

    // 两个接口并发请求；各自成功/失败独立呈现，互不阻塞
    var secP = fetch(BASE + '/api/selfcheck', { cache: 'no-store' })
      .then(function (r) { return r.json(); })
      .catch(function (e) { return { __err: String(e) }; });
    var netP = fetch(BASE + '/api/netcheck', { cache: 'no-store' })
      .then(function (r) { return r.json(); })
      .catch(function (e) { return { __err: String(e) }; });

    Promise.all([secP, netP]).then(function (res) {
      btn.disabled = false;
      btn.textContent = '重新体检';
      var sec = res[0], net = res[1];

      // --- 安全检查 ---
      var secRows = [], secPass = 0, secTotal = 0, secErr = false;
      if (sec && !sec.__err) {
        var checks = sec.checks || [];
        secTotal = checks.length;
        checks.forEach(function (c) {
          if (c.ok) secPass++;
          secRows.push('<div class="checkup-row">' +
            '<b class="' + (c.ok ? 'ok' : 'bad') + '">' + (c.ok ? '✓' : '✗') + '</b>' +
            '<span>' + esc(c.name) + '</span>' +
            (c.detail ? '<div class="sub">' + esc(c.detail) +
              (c.hint ? ' ｜ ' + esc(c.hint) : '') + '</div>' : '') + '</div>');
        });
        if (!checks.length) {
          secErr = true;
          secRows.push('<div class="checkup-row"><b class="bad">✗</b><span>' +
            esc(sec.status_text || '没有检查项') + '</span></div>');
        }
      } else {
        secErr = true;
        secRows.push('<div class="checkup-row"><b class="bad">✗</b><span>自检请求失败：' +
          esc(sec && sec.__err ? sec.__err : '未知') + '</span></div>');
      }
      $('checkup-sec-list').innerHTML = secRows.join('');
      $('checkup-sec-badge').textContent = secErr ? '异常' : (secPass + '/' + secTotal + ' 通过');
      $('checkup-sec-badge').className = 'checkup-badge ' + (secErr ? 'bad' : 'ok');

      // --- 访问诊断 ---
      var netRows = [], netBad = 0;
      if (net && !net.__err) {
        var facts = [
          ['访问入口', net.access_mode || '统一网关', ''],
          ['Web 通道', net.port_listening ? 'Unix Socket 就绪' : 'Socket 未就绪', net.port_listening ? 'ok' : 'bad'],
          ['安全模式', net.security_mode || '—', ''],
          ['自愈守护', net.watchdog_enabled ? '已启用' : '已禁用', net.watchdog_enabled ? 'ok' : 'warn'],
          ['当前 Host', net.host || '—', ''],
          ['当前 Origin', net.origin || '—', ''],
          ['可信域名', (net.trusted_origins && net.trusted_origins.length) ? net.trusted_origins.join('、') : '（无）', '']
        ];
        facts.forEach(function (x) {
          if (x[2] === 'bad' || x[2] === 'warn') netBad++;
          netRows.push('<div class="checkup-row">' +
            '<b>' + esc(x[0]) + '</b><span class="' + x[2] + '">' + esc(x[1]) + '</span></div>');
        });
        $('checkup-net-hints').innerHTML = (net.hints || []).map(function (h) {
          var isWarn = /^警告|未登记|禁用/.test(h);
          return '<div class="' + (isWarn ? 'warn' : '') + '">' + esc(h) + '</div>';
        }).join('');
      } else {
        netBad++;
        netRows.push('<div class="checkup-row"><b>诊断</b><span class="bad">诊断请求失败：' +
          esc(net && net.__err ? net.__err : '未知') + '</span></div>');
      }
      $('checkup-net-list').innerHTML = netRows.join('');
      $('checkup-net-badge').textContent = netBad ? (netBad + ' 项异常') : '正常';
      $('checkup-net-badge').className = 'checkup-badge ' + (netBad ? 'bad' : 'ok');

      // --- 汇总条 ---
      var problems = (secErr ? 1 : (secTotal - secPass)) + netBad;
      if (problems === 0) {
        card.className = 'card checkup-card all-ok';
        $('checkup-icon').textContent = '✓';
        $('checkup-verdict').textContent = secTotal + ' 项检查通过 · 访问链路正常';
        $('checkup-count').textContent = '安全检查 ' + secPass + '/' + secTotal + ' · 访问诊断正常';
        pill('ok', '体检完成');
      } else if (problems <= 2) {
        card.className = 'card checkup-card has-warn';
        $('checkup-icon').textContent = '!';
        $('checkup-verdict').textContent = problems + ' 项待确认 · 详见下方';
        $('checkup-count').textContent = '安全检查 ' + secPass + '/' + secTotal + ' · 访问诊断 ' + (netBad ? netBad + ' 项异常' : '正常');
        pill('warn', '体检有提醒');
      } else {
        card.className = 'card checkup-card has-error';
        $('checkup-icon').textContent = '!';
        $('checkup-verdict').textContent = problems + ' 项异常 · 暂不建议清理';
        $('checkup-count').textContent = '安全检查 ' + secPass + '/' + secTotal + ' · 访问诊断 ' + (netBad ? netBad + ' 项异常' : '正常');
        pill('danger', '体检发现异常');
      }
    });
  }
  $('btn-checkup').addEventListener('click', checkup);
  $('btn-scan').addEventListener('click', function () { scan(true); });
  $('btn-clean').addEventListener('click', clean);

  // ===== v1.8.4：恢复诊断包导出绑定 =====
  // v1.8.0 重写 app.js 时误删了这段，导致按钮存在但点了没反应（v1.8.0~v1.8.3 均有此 bug）。
  // 统一走 <a href="/api/diagnose" download> 标准导航下载：飞牛 App WebView 会拦截
  // fetch→blob→a.click() 路径（实测弹「下载失败」），标准导航在浏览器和 App 里都可靠。
  $('btn-export-diag').addEventListener('click', function () {
    var btn = $('btn-export-diag');
    btn.disabled = true;
    // v1.8.5：实测后端采集约 5 秒才返回 zip，先弹提示（3.5 秒自动消失），
    // 避免用户以为按钮没反应而反复点。
    showToast('正在采集诊断包', '约 5 秒后会弹出下载框，请稍候', 3500);
    pill('busy', '正在采集诊断…');
    var a = document.createElement('a');
    a.href = BASE + '/api/diagnose';
    a.download = 'fncleankernel-diagnose.zip';
    document.body.appendChild(a);
    try {
      a.click();
      pill('ok', '诊断包下载已开始；若 App 未弹出保存，请点右上角「···」用浏览器打开');
    } catch (e) {
      pill('danger', '下载启动失败：' + String(e));
    }
    document.body.removeChild(a);
    setTimeout(function () { btn.disabled = false; }, 3000);
  });

  // ===== v1.7.4 SSH 状态实时刷新 =====
  // 扫描结果里的 SSH 状态是缓存的（页面加载时取一次），用户开了 SSH 后横幅不会消失。
  // 这里加轻量轮询（只查 systemctl is-active，毫秒级）+ 手动刷新按钮。
  var sshTimer = null;  // lastScan 在文件顶部已声明，这里不要重复 var
  function refreshSsh(showFeedback) {
    fetch(BASE + '/api/ssh-status', { cache: 'no-store' })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        if (!d.ok || !d.ssh) return;
        if (lastScan) renderDevice(lastScan, d.ssh);
        if (showFeedback) {
          pill(d.ssh.ok ? 'ok' : 'warn', d.ssh.ok ? 'SSH 已开启' : 'SSH 仍未开启');
        }
      })
      .catch(function () { /* 轮询失败静默，不影响主流程 */ });
  }
  $('btn-ssh-refresh').addEventListener('click', function () {
    refreshSsh(true);
  });
  // 页面加载后 30 秒起轮询，每 30 秒一次；只在 SSH 未开启时有用，开了之后停掉
  sshTimer = setInterval(function () {
    var banner = $('ssh-banner');
    if (banner && banner.hidden === false) refreshSsh(false);
  }, 30000);

  scan();
})();

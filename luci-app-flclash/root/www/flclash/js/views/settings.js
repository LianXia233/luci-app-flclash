/* View: 设置 — networking / core / appearance / service, persisted to
 * config.yaml by the backend so settings survive restarts (and work while
 * the core is stopped). */
(function () {
  'use strict';

  const ui = window.FlClashUI;
  const icon = window.FlClashIcons.svg;

  function settings(ctx) {
    const api = ctx.api;
    const root = document.createElement('div');
    root.className = 'view page';
    const cfg = ctx.state.config || {};
    const status = ctx.state.status || {};

    /* Generic switches are saved in one batch. Remember the value from
     * before the user's edit so a failed save can roll it back. */
    const switchKeys = ['allowLan', 'interruptConnections', 'autoDisableOffload', 'webuiWanAccess'];
    let pendingSwitch = {};
    let serviceBusy = false;
    function paintSaveDirty() {
      const button = ui.$('[data-act="save"]', root);
      if (button) button.classList.toggle('is-dirty', Object.keys(pendingSwitch).length > 0);
    }

    root.innerHTML =
      '<div class="settings-group"><div class="settings-title">网络与代理</div>' +
        '<div class="settings-card">' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">出站模式</div><div class="row-desc">规则 / 全局 / 直连</div></div>' +
            '<select class="select" data-cfg="mode"><option value="rule">规则</option><option value="global">全局</option><option value="direct">直连</option></select></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">透明代理模式</div><div class="row-desc" data-role="proxy-desc">off 关闭 / TPROXY(默认，含UDP) / REDIRECT(仅 TCP 兼容) / TUN(三层接管)</div></div>' +
            '<div class="row" style="gap:8px;flex-wrap:nowrap"><span class="chip" data-role="proxy-chip">—</span>' +
            '<select class="select" data-cfg="proxyMode"><option value="off">关闭</option><option value="redirect">REDIRECT (TCP)</option><option value="tproxy">TPROXY (TCP+UDP)</option><option value="tun">TUN (虚拟网卡)</option></select></div></div>' +
          '<div class="settings-row" data-role="redir-port-row" hidden><div class="row-copy"><div class="row-title">Redirect 端口</div><div class="row-desc">仅 REDIRECT 模式使用，默认 7893</div></div>' +
            '<input class="input input-num" type="number" min="1" max="65535" data-cfg="redirPort" placeholder="7893"></div>' +
          '<div class="settings-row" data-role="tproxy-port-row" hidden><div class="row-copy"><div class="row-title">TProxy 端口</div><div class="row-desc">仅 TPROXY 模式使用，默认 7894</div></div>' +
            '<input class="input input-num" type="number" min="1" max="65535" data-cfg="tproxyPort" placeholder="7894"></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">混合端口</div><div class="row-desc">HTTP / SOCKS 共用端口</div></div>' +
            '<input class="input input-num" type="number" min="1" max="65535" data-cfg="mixedPort"></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">IPv6 策略</div><div class="row-desc">proxy 双栈代理 / off 过滤 AAAA 防泄漏 / direct 直连</div></div>' +
            '<select class="select" data-cfg="ipv6Mode"><option value="proxy">proxy</option><option value="off">off</option><option value="direct">direct</option></select></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">QUIC / UDP 443</div><div class="row-desc">proxy 代理 / reject 强制回落 TCP / bypass 直连</div></div>' +
            '<select class="select" data-cfg="quic"><option value="proxy">proxy</option><option value="reject">reject</option><option value="bypass">bypass</option></select></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">代理端口范围</div>' +
            '<div class="row-desc">all 全端口 / common 仅 80·443·8080·8443 / custom 自定义；范围外在内核层绕过</div></div>' +
            '<select class="select" data-cfg="portMode"><option value="all">all</option><option value="common">common</option><option value="custom">custom</option></select></div>' +
          '<div class="settings-row" data-role="port-list-row" hidden><div class="row-copy"><div class="row-title">自定义端口</div><div class="row-desc">逗号或空格分隔，仅 custom 生效</div></div>' +
            '<input class="input" type="text" data-cfg="portList" placeholder="8080, 9000"></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">允许局域网连接</div><div class="row-desc">其它设备可经混合端口代理</div></div>' +
            '<button class="switch" role="switch" aria-checked="false" aria-label="allowLan" data-cfg="allowLan" type="button"><span class="thumb"></span></button></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">切换节点时中断已有连接</div><div class="row-desc">开启后切换节点/策略组立即断开旧连接</div></div>' +
            '<button class="switch" role="switch" aria-checked="true" aria-label="interruptConnections" data-cfg="interruptConnections" type="button"><span class="thumb"></span></button></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">允许不安全连接</div><div class="row-desc">机场节点使用自签/伪装证书时跳过 TLS 校验（即时生效）</div></div>' +
            '<button class="switch" role="switch" aria-checked="false" aria-label="allowInsecure" data-cfg="allowInsecure" type="button"><span class="thumb"></span></button></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">运行期间禁用硬件加速</div><div class="row-desc">避免硬件卸载绕过 netfilter 导致 REDIRECT 失效，停止时自动恢复</div></div>' +
            '<button class="switch" role="switch" aria-checked="true" aria-label="autoDisableOffload" data-cfg="autoDisableOffload" type="button"><span class="thumb"></span></button></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">DNS 引擎与规则</div><div class="row-desc">分流模式、国内外上游、缓存与规则订阅由原生 DNS 引擎统一管理</div></div>' +
            '<button class="btn" data-act="goto-dns" type="button">前往配置</button></div>' +
        '</div></div>' +
      '<div class="settings-group"><div class="settings-title">内核与运行时</div>' +
        '<div class="settings-card">' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">内核（sing-box）</div>' +
            '<div class="row-desc" data-role="core-version">—</div></div>' +
            '<span class="chip chip-plain" data-role="core-source">feed</span></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">防火墙后端</div><div class="row-desc" data-role="firewall-backend">自动检测</div></div>' +
            '<span class="chip chip-plain" data-role="firewall-chip">—</span></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">日志级别</div><div class="row-desc">影响日志详细程度</div></div>' +
            '<select class="select" data-cfg="logLevel"><option value="debug">debug</option><option value="info">info</option><option value="warning">warning</option><option value="error">error</option><option value="silent">silent</option></select></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">内存软上限（GOMEMLIMIT）</div><div class="row-desc">例如 128MiB；留空自动按内存大小检测</div></div>' +
            '<input class="input input-num" type="text" data-cfg="memLimit" placeholder="auto"></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">GC 目标百分比（GOGC）</div><div class="row-desc">10–200，小内存路由器可适当调低；留空默认</div></div>' +
            '<input class="input input-num" type="text" data-cfg="gcPercent" placeholder="auto"></div>' +
        '</div></div>' +
      '<div class="settings-group"><div class="settings-title">外观与访问</div>' +
        '<div class="settings-card">' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">允许从 WAN 访问 WebUI</div><div class="row-desc">默认关闭（仅 LAN 访问）；开启后 WAN 客户端也可访问</div></div>' +
            '<button class="switch" role="switch" aria-checked="false" aria-label="webuiWanAccess" data-cfg="webuiWanAccess" type="button"><span class="thumb"></span></button></div>' +
          '<div class="settings-row settings-theme-row"><div class="row-copy"><div class="row-title">主题</div><div class="row-desc">亮色 / 暗色 / 跟随系统</div></div>' +
            '<div class="segmented" data-theme-seg role="group" aria-label="主题">' +
              [['light', '亮色'], ['dark', '暗色'], ['auto', '自动']].map(function (item) {
                return '<button class="segment" type="button" data-theme-mode="' + item[0] + '">' + item[1] + '</button>';
              }).join('') +
            '</div></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">仪表盘卡片</div><div class="row-desc">选择仪表盘上显示的信息块</div></div>' +
            '<button class="btn" data-act="dashcards" type="button">编辑</button></div>' +
        '</div></div>' +
      '<div class="settings-group"><div class="settings-title">服务</div>' +
        '<div class="settings-card">' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">运行状态</div><div class="row-desc" data-role="state">—</div></div>' +
            '<button class="btn" data-act="toggle" type="button">—</button></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">重启内核</div><div class="row-desc">保留配置,重建连接</div></div>' +
            '<button class="btn" data-act="restart" type="button">重启</button></div>' +
        '</div></div>' +
      '<div class="page-toolbar settings-savebar" style="justify-content:flex-end"><button class="btn is-primary" data-act="save" type="button">' + icon('check', 16) + '保存设置</button></div>';

    const controls = {
      mode: ui.$('[data-cfg="mode"]', root),
      proxyMode: ui.$('[data-cfg="proxyMode"]', root),
      redirPort: ui.$('[data-cfg="redirPort"]', root),
      tproxyPort: ui.$('[data-cfg="tproxyPort"]', root),
      allowInsecure: ui.$('[data-cfg="allowInsecure"]', root),
      ipv6Mode: ui.$('[data-cfg="ipv6Mode"]', root),
      quic: ui.$('[data-cfg="quic"]', root),
      portMode: ui.$('[data-cfg="portMode"]', root),
      portList: ui.$('[data-cfg="portList"]', root),
      mixedPort: ui.$('[data-cfg="mixedPort"]', root),
      logLevel: ui.$('[data-cfg="logLevel"]', root),
      memLimit: ui.$('[data-cfg="memLimit"]', root),
      gcPercent: ui.$('[data-cfg="gcPercent"]', root),
      allowLan: ui.$('[data-cfg="allowLan"]', root),
      interruptConnections: ui.$('[data-cfg="interruptConnections"]', root),
      autoDisableOffload: ui.$('[data-cfg="autoDisableOffload"]', root),
      webuiWanAccess: ui.$('[data-cfg="webuiWanAccess"]', root)
    };

    function paintPortList() {
      const row = ui.$('[data-role="port-list-row"]', root);
      if (row) row.hidden = controls.portMode.value !== 'custom';
    }

    function paintProxyPorts() {
      const m = controls.proxyMode.value;
      const redirRow = ui.$('[data-role="redir-port-row"]', root);
      const tproxyRow = ui.$('[data-role="tproxy-port-row"]', root);
      if (redirRow) redirRow.hidden = m !== 'redirect';
      if (tproxyRow) tproxyRow.hidden = m !== 'tproxy';
    }

    function fill() {
      const cfgNow = ctx.state.config || {};
      const statusNow = ctx.state.status || {};
      controls.mode.value = cfgNow.mode || statusNow.mode || 'rule';
      controls.proxyMode.value = statusNow.proxyMode || cfgNow.proxyMode || 'tproxy';
      paintProxyPorts();
      controls.redirPort.value = cfgNow.redirPort || 7893;
      controls.tproxyPort.value = cfgNow.tproxyPort || 7894;
      controls.ipv6Mode.value = statusNow.ipv6Mode || cfgNow.ipv6Mode || 'proxy';
      controls.quic.value = statusNow.quic || cfgNow.quic || 'proxy';
      controls.portMode.value = cfgNow.portMode || statusNow.portMode || 'all';
      controls.portList.value = (cfgNow.portList || statusNow.portList || []).join(', ');
      paintPortList();
      controls.mixedPort.value = cfgNow.mixedPort || statusNow.mixedPort || 7892;
      const rawLvl = cfgNow.logLevel || statusNow.logLevel || 'warning';
      controls.logLevel.value = rawLvl === 'warn' ? 'warning' : rawLvl;
      controls.memLimit.value = cfgNow.memLimit || '';
      controls.gcPercent.value = cfgNow.gcPercent || '';
      switchKeys.forEach(function (key) {
        if (Object.prototype.hasOwnProperty.call(pendingSwitch, key)) return;
        const def = (key === 'interruptConnections' || key === 'autoDisableOffload');
        const value = cfgNow[key] != null ? cfgNow[key] : (statusNow[key] != null ? statusNow[key] : def);
        ui.setSwitch(controls[key], !!value);
      });
      /* 「允许不安全连接」在 UCI 里，不走 config.yaml：单独读取。 */
      ctx.api.allowInsecure().then(function (data) {
        if (controls.allowInsecure)
          ui.setSwitch(controls.allowInsecure, !!(data && data.allow_insecure));
      }).catch(function () { /* backend not available: leave switch untouched */ });
      const fw = statusNow.firewallBackend || cfgNow.firewallBackend;
      const fwChip = ui.$('[data-role="firewall-chip"]', root);
      if (fwChip) fwChip.textContent = fw ? fw.toUpperCase() : '—';
      const fwDesc = ui.$('[data-role="firewall-backend"]', root);
      if (fwDesc) fwDesc.textContent = fw === 'iptables'
        ? 'iptables (TPROXY/REDIRECT)' : 'nftables (fw4) · 兼容 iptables';
      const running = !!statusNow.running;
      const stateNode = ui.$('[data-role="state"]', root);
      if (stateNode) stateNode.textContent = running ? '运行中' : '已停止(设置仍可保存)';
      const toggle = ui.$('[data-act="toggle"]', root);
      if (toggle) {
        toggle.textContent = running ? '停止' : '启动';
        toggle.classList.toggle('is-danger', running);
      }
    }

    function fillProxy() {
      if (!ctx.api.proxyStatus) return;
      ctx.api.proxyStatus().then(function (data) {
        const on = !!(data && (data.enabled || data.rulesActive));
        if (data && data.proxyMode) {
          controls.proxyMode.value = data.proxyMode;
          paintProxyPorts();
        }
        const chip = ui.$('[data-role="proxy-chip"]', root);
        if (chip) {
          chip.textContent = on ? '已开启' : '已关闭';
          chip.className = 'chip ' + (on ? 'is-ok' : '');
        }
        const desc = ui.$('[data-role="proxy-desc"]', root);
        if (desc && data) {
          desc.textContent = '接口 ' + (data.lanInterface || 'br-lan') +
            ' · REDIR ' + (data.redirPort || 7893) +
            ' · TPROXY ' + (data.tproxyPort || 7894) +
            ' · DNS ' + (data.dnsPort || 1053);
        }
        if (data && data.firewallBackend) {
          const fwChip = ui.$('[data-role="firewall-chip"]', root);
          if (fwChip) fwChip.textContent = data.firewallBackend.toUpperCase();
          const fwDesc = ui.$('[data-role="firewall-backend"]', root);
          if (fwDesc) fwDesc.textContent = data.firewallBackend === 'iptables'
            ? 'iptables (TPROXY/REDIRECT)' : 'nftables (fw4) · 兼容 iptables';
        }
      }).catch(function () { /* backend not available: leave switch untouched */ });
    }

    /* Lifecycle calls answer 202 {taskId}; wait for the task result so the
     * toast reflects the real outcome, not just that the request was queued. */
    function settleTask(reply) {
      if (reply && reply.taskId && ctx.comm) {
        return ctx.comm.waitTask(reply.taskId).then(function (task) {
          if (task && task.state === 'failed') throw new Error(task.error || '任务失败');
          return task || reply;
        });
      }
      return reply;
    }

    function fillCoreInfo() {
      const node = ui.$('[data-role="core-version"]', root);
      if (!node) return;
      ctx.api.coreInfo().then(function (info) {
        const version = info.singbox_version || '未安装';
        const tail = info.version_ok === false
          ? ' · 需要 >= ' + (info.min_version || '1.15.0-alpha13')
          : ' · 来源 ' + (info.source || 'feed');
        node.textContent = version + tail;
        const chip = ui.$('[data-role="core-source"]', root);
        if (chip) {
          chip.textContent = info.version_ok === false ? '版本过低' : (info.source || 'feed');
          chip.classList.toggle('chip-warn', info.version_ok === false);
        }
      }).catch(function () { node.textContent = '读取失败'; });
    }

    api.config().then(function (data) { ctx.state.config = data; fill(); }).catch(function () { fill(); });
    fill();
    fillProxy();
    fillCoreInfo();

    switchKeys.forEach(function (key) {
      controls[key].addEventListener('click', function () {
        if (controls[key].dataset.busy === '1') return;
        if (!Object.prototype.hasOwnProperty.call(pendingSwitch, key)) {
          pendingSwitch[key] = ui.isSwitchOn(controls[key]);
        }
        ui.setSwitch(controls[key], !ui.isSwitchOn(controls[key]));
        paintSaveDirty();
      });
    });

    /* 「允许不安全连接」存在 UCI（不是 config.yaml），即时保存，
     * 不参与「保存设置」的批处理。 */
    if (controls.allowInsecure) {
      controls.allowInsecure.addEventListener('click', function () {
        if (controls.allowInsecure.dataset.busy === '1') return;
        const next = !ui.isSwitchOn(controls.allowInsecure);
        controls.allowInsecure.dataset.busy = '1';
        controls.allowInsecure.disabled = true;
        ctx.api.setAllowInsecure(next)
          .then(function () {
            ui.setSwitch(controls.allowInsecure, next);
            ui.toast(next ? '已允许不安全连接（重启内核后生效）' : '已关闭允许不安全连接（重启内核后生效）', 'ok');
          })
          .catch(function (error) { ui.toast('保存失败: ' + error.message, 'error'); })
          .then(function () {
            controls.allowInsecure.disabled = false;
            delete controls.allowInsecure.dataset.busy;
          });
      });
    }

    ui.$('[data-act="goto-dns"]', root).addEventListener('click', function () {
      ctx.navigate('dnsEngine');
    });

    controls.portMode.addEventListener('change', paintPortList);
    controls.proxyMode.addEventListener('change', function () {
      const mode = controls.proxyMode.value;
      paintProxyPorts();
      controls.proxyMode.disabled = true;
      ctx.api.setProxyMode(mode)
        .then(function () {
          ui.toast('透明代理模式已切换', 'ok');
          return fillProxy();
        })
        .catch(function (error) { ui.toast('切换失败: ' + error.message, 'error'); })
        .then(function () {
          controls.proxyMode.disabled = false;
        });
    });
    /* 3-state theme: the segmented control reflects the *preference*
     * (light/dark/auto), not the resolved palette, and stays in sync when the
     * header or rail button changes it. */
    const segTheme = ui.$('[data-theme-seg]', root);
    const paintThemeSeg = function (pref) {
      ui.$$('.segment', segTheme).forEach(function (btn) {
        btn.classList.toggle('is-active', btn.getAttribute('data-theme-mode') === pref);
      });
    };
    paintThemeSeg(ctx.themePref ? ctx.themePref() : 'light');
    if (segTheme) {
      segTheme.addEventListener('click', function (event) {
        const btn = event.target.closest('.segment');
        if (!btn) return;
        paintThemeSeg(btn.getAttribute('data-theme-mode'));
        ctx.setTheme(btn.getAttribute('data-theme-mode'));
      });
    }
    const onThemeChange = function (event) { paintThemeSeg(event.detail); };
    document.addEventListener('flclash:theme', onThemeChange);
    ctx.onTeardown(function () { document.removeEventListener('flclash:theme', onThemeChange); });

    ui.$('[data-act="dashcards"]', root).addEventListener('click', function () {
      if (ctx.openLayoutEditor) ctx.openLayoutEditor();
    });

    const toggleBtn = ui.$('[data-act="toggle"]', root);
    toggleBtn.addEventListener('click', function () {
      if (serviceBusy) return;
      serviceBusy = true;
      toggleBtn.disabled = true;
      toggleBtn.classList.add('is-busy');
      toggleBtn.setAttribute('aria-busy', 'true');
      toggleBtn.textContent = '处理中…';
      const running = !!(ctx.state.status && ctx.state.status.running);
      ctx.api.service(running ? 'stop' : 'start')
        .then(settleTask)
        .then(function () { ui.toast(running ? '内核已停止' : '内核已启动', 'ok'); return ctx.refreshStatus(); })
        .catch(function (error) { ui.toast('操作失败: ' + error.message, 'error'); })
        .then(function () {
          serviceBusy = false;
          toggleBtn.disabled = false;
          toggleBtn.classList.remove('is-busy');
          toggleBtn.removeAttribute('aria-busy');
          fill();
        });
    });

    const restartBtn = ui.$('[data-act="restart"]', root);
    restartBtn.addEventListener('click', function () {
      if (serviceBusy) return;
      serviceBusy = true;
      const original = restartBtn.textContent;
      restartBtn.disabled = true;
      restartBtn.classList.add('is-busy');
      restartBtn.setAttribute('aria-busy', 'true');
      restartBtn.textContent = '重启中…';
      ctx.api.service('restart')
        .then(settleTask)
        .then(function () { ui.toast('内核已重启', 'ok'); return ctx.refreshStatus(); })
        .catch(function (error) { ui.toast('重启失败: ' + error.message, 'error'); })
        .then(function () {
          serviceBusy = false;
          restartBtn.disabled = false;
          restartBtn.classList.remove('is-busy');
          restartBtn.removeAttribute('aria-busy');
          restartBtn.textContent = original;
        });
    });

    ui.$('[data-act="save"]', root).addEventListener('click', function (event) {
      const button = event.currentTarget;
      if (button.disabled) return;
      /* The input carries min/max, but a typed or pasted value can still
       * bypass them; validate before sending anything to the backend. */
      const port = Number(controls.mixedPort.value);
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        ui.toast('混合端口需在 1-65535 之间', 'error');
        controls.mixedPort.focus();
        return;
      }
      const redirPort = Number(controls.redirPort.value || 7893);
      const tproxyPort = Number(controls.tproxyPort.value || 7894);
      if (!Number.isInteger(redirPort) || redirPort < 1 || redirPort > 65535) {
        ui.toast('Redirect 端口需在 1-65535 之间', 'error');
        controls.redirPort.focus();
        return;
      }
      if (!Number.isInteger(tproxyPort) || tproxyPort < 1 || tproxyPort > 65535) {
        ui.toast('TProxy 端口需在 1-65535 之间', 'error');
        controls.tproxyPort.focus();
        return;
      }
      button.disabled = true;
      button.classList.add('is-busy');
      button.setAttribute('aria-busy', 'true');
      button.textContent = '保存中…';
      switchKeys.forEach(function (key) { controls[key].disabled = true; });
      const patch = {
        mode: controls.mode.value,
        mixedPort: port,
        redirPort: redirPort,
        tproxyPort: tproxyPort,
        logLevel: controls.logLevel.value,
        memLimit: (controls.memLimit.value || '').trim(),
        gcPercent: (controls.gcPercent.value || '').trim(),
        allowLan: ui.isSwitchOn(controls.allowLan),
        interruptConnections: ui.isSwitchOn(controls.interruptConnections),
        autoDisableOffload: ui.isSwitchOn(controls.autoDisableOffload),
        webuiWanAccess: ui.isSwitchOn(controls.webuiWanAccess),
        ipv6Mode: controls.ipv6Mode.value,
        quic: controls.quic.value,
        portMode: controls.portMode.value,
        portList: (controls.portList.value || '').split(/[\s,]+/).filter(Boolean)
      };
      ctx.api.saveConfig(patch)
        .then(function () {
          ctx.state.config = patch;
          pendingSwitch = {};
          ui.toast('设置已保存(重启后依然生效)', 'ok');
          return ctx.refreshStatus().catch(function () {});
        })
        .catch(function (error) {
          /* Roll back only the switches the user changed in this batch. */
          Object.keys(pendingSwitch).forEach(function (key) {
            ui.setSwitch(controls[key], pendingSwitch[key]);
          });
          pendingSwitch = {};
          ui.toast('保存失败: ' + error.message, 'error');
        })
        .then(function () {
          button.disabled = false;
          button.classList.remove('is-busy');
          button.removeAttribute('aria-busy');
          button.innerHTML = icon('check', 16) + '保存设置';
          switchKeys.forEach(function (key) { controls[key].disabled = false; });
          paintSaveDirty();
        });
    });

    return root;
  }

  window.FlClashViews = window.FlClashViews || {};
  window.FlClashViews.settings = settings;
})();

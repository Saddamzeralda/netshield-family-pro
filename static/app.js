/**
 * Router & Parental Control Guard - Frontend Controller
 */

(function () {
  "use strict";

  const SECTION_META = {
    overview: {
      title: "نظرة عامة على الشبكة والراوتر",
      subtitle:
        "تحليل فوري لبوابة الراوتر، خوادم الـ DNS، ومستوى الحماية العائلية على شبكتك الحالية.",
    },
    "live-domains": {
      title: "سجل النطاقات المباشر (مزامنة لحظية)",
      subtitle:
        "متابعة لحظية للنطاقات والروابط المكتشفة عبر NextDNS وسجل هذا الجهاز، مع كشف تلقائي لتبديل الشبكة.",
    },
    "dns-lab": {
      title: "فحص الـ DNS واختبار الحجب",
      subtitle:
        "تحقق من حجب أي نطاق على شبكتك الحالية واحصل على عناوين DNS العائلية الموصى بها.",
    },
    devices: {
      title: "الأجهزة المتصلة على الشبكة",
      subtitle:
        "تعرّف على الأجهزة المتصلة وانسخ عنوان الـ MAC لإضافته في الرقابة الأبوية بالراوتر.",
    },
    guide: {
      title: "دليل إعداد الرقابة الأبوية",
      subtitle:
        "خطوات عملية حسب طراز الراوتر بالإضافة إلى حماية الهواتف وأجهزة الكمبيوتر.",
    },
    license: {
      title: "التفعيل والترخيص التجاري",
      subtitle:
        "إدارة ترخيص NetShield Family Pro ومعلومات الإصدار والخصوصية.",
    },
  };

  const state = {
    overview: null,
    devices: [],
    liveSnapshot: null,
    domainFilter: "",
    loadingOverview: false,
    loadingDevices: false,
  };

  // DOM Helpers
  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function showToast(message) {
    const container = $("#toast-container");
    const toast = document.createElement("div");
    toast.className = "toast";
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => {
      toast.remove();
    }, 3200);
  }

  async function copyText(text, successMsg) {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      showToast(successMsg || `تم النسخ: ${text}`);
    } catch {
      showToast("تعذر النسخ التلقائي، يمكنك النسخ يدوياً.");
    }
  }

  // Theme Toggle
  function initTheme() {
    const saved = localStorage.getItem("rpg_theme") || "light";
    applyTheme(saved);
    $$(".theme-toggle-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const current = document.documentElement.getAttribute("data-theme");
        applyTheme(current === "dark" ? "light" : "dark");
      });
    });
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("rpg_theme", theme);
    const label = $(".theme-label");
    if (label) {
      label.textContent = theme === "dark" ? "المظهر الفاتح" : "المظهر الداكن";
    }
  }

  // Navigation & Mobile Drawer
  function initNavigation() {
    const sidebar = $("#sidebar");
    const backdrop = $("#sidebar-backdrop");
    const menuBtn = $("#menu-toggle-btn");

    function closeDrawer() {
      sidebar.classList.remove("open");
      backdrop.hidden = true;
      menuBtn.setAttribute("aria-expanded", "false");
    }

    menuBtn.addEventListener("click", () => {
      const isOpen = sidebar.classList.toggle("open");
      backdrop.hidden = !isOpen;
      menuBtn.setAttribute("aria-expanded", String(isOpen));
    });

    backdrop.addEventListener("click", closeDrawer);

    $$(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.section;
        $$(".nav-item").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");

        $$(".content-section").forEach((sec) => {
          sec.hidden = sec.id !== `section-${target}`;
        });

        const meta = SECTION_META[target];
        if (meta) {
          $("#page-title").textContent = meta.title;
          $("#page-subtitle").textContent = meta.subtitle;
        }
        closeDrawer();
      });
    });
  }

  // Guide Tabs
  function initTabs() {
    $$(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const tab = btn.dataset.tab;
        $$(".tab-btn").forEach((b) => {
          b.classList.remove("active");
          b.setAttribute("aria-selected", "false");
        });
        btn.classList.add("active");
        btn.setAttribute("aria-selected", "true");

        $$(".tab-panel").forEach((panel) => {
          panel.hidden = panel.id !== `tab-${tab}`;
        });
      });
    });
  }

  // Render Network Overview
  function renderOverview(data) {
    state.overview = data;

    // Safety Score Hero
    const score = Number(data.safety_score ?? 0);
    const scoreEl = $("#safety-score-val");
    const barEl = $("#safety-bar-fill");
    const scoreLabel = $("#safety-score-label");
    const recList = $("#safety-recommendations");
    if (scoreEl && barEl && scoreLabel) {
      scoreEl.textContent = String(score);
      barEl.style.width = `${score}%`;
      if (score >= 80) {
        scoreLabel.className = "pill pill-success";
        scoreLabel.textContent = "حماية قوية";
        barEl.style.backgroundColor = "var(--success)";
      } else if (score >= 50) {
        scoreLabel.className = "pill pill-warning";
        scoreLabel.textContent = "حماية متوسطة";
        barEl.style.backgroundColor = "var(--warning)";
      } else {
        scoreLabel.className = "pill pill-danger";
        scoreLabel.textContent = "يحتاج تحسين";
        barEl.style.backgroundColor = "var(--danger)";
      }
    }
    if (recList) {
      recList.textContent = "";
      const recs = data.recommendations || [];
      if (recs.length > 0) {
        recList.hidden = false;
        recs.forEach((r) => {
          const li = document.createElement("li");
          li.textContent = r;
          recList.appendChild(li);
        });
      } else {
        recList.hidden = true;
      }
    }

    const gw = data.gateway_ip || "غير متوفر";
    $("#kpi-gateway").textContent = gw;

    const router = data.router || {};
    $("#kpi-router-brand").textContent = router.detected_brand
      ? `النوع المكتشف: ${router.detected_brand}`
      : router.reachable
      ? "صفحة الراوتر متاحة"
      : "تعذر اكتشاف الطراز تلقائياً";

    // Protection KPI
    const badgeEl = $("#kpi-protection-badge");
    badgeEl.textContent = "";
    const pill = document.createElement("span");
    const levelMap = {
      protected: { text: "محمي (DNS عائلي)", cls: "pill-success" },
      partial: { text: "حماية جزئية", cls: "pill-warning" },
      unknown: { text: "يعتمد على الراوتر", cls: "pill-info" },
      unprotected: { text: "غير محمي", cls: "pill-danger" },
    };
    const lvl = levelMap[data.protection_level] || levelMap.unknown;
    pill.className = `pill ${lvl.cls}`;
    pill.textContent = lvl.text;
    badgeEl.appendChild(pill);
    $("#kpi-protection-meta").textContent = data.protection_summary || "";

    // Interface KPI
    $("#kpi-interface").textContent = data.interface_name || "غير محدد";
    $("#kpi-local-ip").textContent = data.local_ip
      ? `IP المحلي: ${data.local_ip}`
      : "";

    // Router Details Card
    const reachPill = $("#router-reach-pill");
    reachPill.className = `pill ${router.reachable ? "pill-success" : "pill-danger"}`;
    reachPill.textContent = router.reachable ? "متصل وقابل للفتح" : "غير مستجيب";

    const detailsBody = $("#router-details-body");
    detailsBody.textContent = "";
    const rows = [
      ["عنوان البوابة (Gateway)", gw, true],
      ["الرابط المباشر", router.url || `http://${gw}`, true],
      ["الطراز / الخادم", router.detected_brand || router.server || "غير معلن", false],
      ["عنوان الصفحة", router.title || "—", false],
    ];
    rows.forEach(([k, v, isLtr]) => {
      const row = document.createElement("div");
      row.className = "detail-row";
      const kSpan = document.createElement("span");
      kSpan.className = "detail-key";
      kSpan.textContent = k;
      const vSpan = document.createElement("span");
      vSpan.className = `detail-val${isLtr ? " ltr-text" : ""}`;
      vSpan.textContent = v;
      row.append(kSpan, vSpan);
      detailsBody.appendChild(row);
    });

    const openBtn = $("#open-router-btn");
    if (router.url && data.gateway_ip) {
      openBtn.href = router.url;
      openBtn.classList.remove("disabled");
      openBtn.setAttribute("aria-disabled", "false");
    } else {
      openBtn.href = "#";
      openBtn.classList.add("disabled");
      openBtn.setAttribute("aria-disabled", "true");
    }

    $("#copy-gateway-btn").onclick = () =>
      copyText(data.gateway_ip, `تم نسخ عنوان الراوتر: ${data.gateway_ip}`);

    // DNS Servers Card
    const dnsBody = $("#dns-list-body");
    dnsBody.textContent = "";
    const servers = data.dns_servers || [];
    if (servers.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-hint";
      empty.textContent = "لم يتم العثور على خوادم DNS نشطة.";
      dnsBody.appendChild(empty);
    } else {
      servers.forEach((dns) => {
        const item = document.createElement("div");
        item.className = "dns-item";

        const left = document.createElement("div");
        const ipEl = document.createElement("div");
        ipEl.className = "detail-val ltr-text";
        ipEl.textContent = dns.ip;
        const nameEl = document.createElement("div");
        nameEl.className = "dns-item-name";
        nameEl.textContent = dns.name;
        left.append(ipEl, nameEl);

        const statusPill = document.createElement("span");
        if (dns.is_family_safe === true) {
          statusPill.className = "pill pill-success";
          statusPill.textContent = "فلترة عائلية";
        } else if (dns.is_family_safe === false) {
          statusPill.className = "pill pill-danger";
          statusPill.textContent = "غير مفلتر";
        } else {
          statusPill.className = "pill pill-neutral";
          statusPill.textContent = "يحتاج فحص";
        }

        item.append(left, statusPill);
        dnsBody.appendChild(item);
      });
    }
  }

  // Render Devices List
  function renderDevices(data) {
    const devices = data.devices || [];
    state.devices = devices;
    $("#kpi-devices").textContent = String(devices.length);
    $("#nav-device-count").textContent = String(devices.length);

    const container = $("#devices-container");
    container.textContent = "";

    if (devices.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-hint";
      empty.textContent =
        "لم يتم اكتشاف أجهزة في جدول ARP المحلي حالياً. تأكد من اتصالك بالشبكة ثم أعد الفحص.";
      container.appendChild(empty);
      return;
    }

    const wrap = document.createElement("div");
    wrap.className = "table-wrap";
    const table = document.createElement("table");
    table.className = "devices-table";

    const thead = document.createElement("thead");
    thead.innerHTML =
      "<tr><th>التسمية (لتسهيل المتابعة)</th><th>عنوان IP</th><th>عنوان MAC</th><th>الشركة المصنعة</th><th>إجراء</th></tr>";
    table.appendChild(thead);

    const tbody = document.createElement("tbody");
    devices.forEach((dev) => {
      const tr = document.createElement("tr");

      // Label cell
      const tdLabel = document.createElement("td");
      const labelRow = document.createElement("div");
      labelRow.className = "label-edit-row";
      const input = document.createElement("input");
      input.type = "text";
      input.className = "input label-input";
      input.placeholder = "مثال: هاتف ابني";
      input.value = dev.label || "";

      const saveBtn = document.createElement("button");
      saveBtn.type = "button";
      saveBtn.className = "btn btn-sm btn-outline";
      saveBtn.textContent = "حفظ";
      saveBtn.addEventListener("click", async () => {
        saveBtn.disabled = true;
        try {
          const res = await fetch("/api/network/devices/label", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ mac: dev.mac, label: input.value }),
          });
          if (!res.ok) throw new Error("فشل الحفظ");
          showToast("تم حفظ تسمية الجهاز بنجاح");
        } catch {
          showToast("تعذر حفظ التسمية، حاول مجدداً");
        } finally {
          saveBtn.disabled = false;
        }
      });
      labelRow.append(input, saveBtn);
      tdLabel.appendChild(labelRow);

      // IP cell
      const tdIp = document.createElement("td");
      tdIp.className = "ltr-text";
      tdIp.textContent = dev.ip;
      if (dev.is_gateway) {
        const tag = document.createElement("span");
        tag.className = "pill pill-info";
        tag.style.marginInlineStart = "6px";
        tag.textContent = "الراوتر";
        tdIp.appendChild(tag);
      } else if (dev.is_self) {
        const tag = document.createElement("span");
        tag.className = "pill pill-success";
        tag.style.marginInlineStart = "6px";
        tag.textContent = "جهازك";
        tdIp.appendChild(tag);
      }

      // MAC cell
      const tdMac = document.createElement("td");
      tdMac.className = "ltr-text";
      tdMac.textContent = dev.mac;

      // Vendor cell
      const tdVendor = document.createElement("td");
      tdVendor.textContent = dev.vendor;

      // Action cell
      const tdAction = document.createElement("td");
      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "btn btn-sm btn-outline";
      copyBtn.textContent = "نسخ MAC";
      copyBtn.addEventListener("click", () =>
        copyText(dev.mac, `تم نسخ MAC: ${dev.mac}`)
      );
      tdAction.appendChild(copyBtn);

      tr.append(tdLabel, tdIp, tdMac, tdVendor, tdAction);
      tbody.appendChild(tr);
    });

    table.appendChild(tbody);
    wrap.appendChild(table);
    container.appendChild(wrap);
  }

  // Fetch Overview & Devices
  async function loadAll(showSuccessToast = false) {
    const rescanBtn = $("#rescan-btn");
    const errBanner = $("#global-error");
    errBanner.hidden = true;
    rescanBtn.disabled = true;
    rescanBtn.classList.add("loading");

    try {
      const [overviewRes, devicesRes] = await Promise.all([
        fetch("/api/network/overview"),
        fetch("/api/network/devices"),
      ]);
      if (!overviewRes.ok) throw new Error("فشل فحص الشبكة والراوتر");
      const overviewData = await overviewRes.json();
      renderOverview(overviewData);

      if (devicesRes.ok) {
        const devicesData = await devicesRes.json();
        renderDevices(devicesData);
      }
      if (showSuccessToast) {
        showToast("تم تحديث فحص الشبكة بنجاح");
      }
    } catch (err) {
      $("#global-error-msg").textContent =
        err.message || "حدث خطأ أثناء الاتصال بالخادم المحلي.";
      errBanner.hidden = false;
    } finally {
      rescanBtn.disabled = false;
      rescanBtn.classList.remove("loading");
    }
  }

  // DNS Domain Tester
  function initDnsTester() {
    const form = $("#dns-test-form");
    const input = $("#domain-input");
    const submitBtn = $("#dns-test-submit");
    const resultBox = $("#dns-test-result");
    const emptyHint = $("#dns-test-empty");

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const domain = input.value.trim();
      if (!domain) return;

      submitBtn.disabled = true;
      submitBtn.textContent = "جاري الفحص...";
      resultBox.hidden = true;

      try {
        const res = await fetch("/api/dns/test", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ domain }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "تعذر فحص النطاق");

        emptyHint.hidden = true;
        resultBox.hidden = false;
        resultBox.textContent = "";

        const header = document.createElement("div");
        header.className = "detail-row";
        const domLabel = document.createElement("strong");
        domLabel.className = "ltr-text";
        domLabel.textContent = data.domain;
        header.append("نتيجة فحص النطاق: ", domLabel);

        const sysRow = document.createElement("div");
        sysRow.className = "detail-row";
        const sysK = document.createElement("span");
        sysK.className = "detail-key";
        sysK.textContent = "على شبكتك الحالية:";
        const sysV = document.createElement("span");
        sysV.className = `pill ${
          data.system_dns.blocked ? "pill-success" : "pill-warning"
        }`;
        sysV.textContent = data.system_dns.blocked
          ? "محجوب / غير متاح"
          : `مفتوح (${(data.system_dns.ips || []).join(", ")})`;
        sysRow.append(sysK, sysV);

        const cfRow = document.createElement("div");
        cfRow.className = "detail-row";
        const cfK = document.createElement("span");
        cfK.className = "detail-key";
        cfK.textContent = "عبر Cloudflare Family (1.1.1.3):";
        const cfV = document.createElement("span");
        cfV.className = `pill ${
          data.cloudflare_family.blocked ? "pill-success" : "pill-neutral"
        }`;
        cfV.textContent = data.cloudflare_family.blocked
          ? "محجوب عائلياً"
          : "مسموح (نطاق آمن)";
        cfRow.append(cfK, cfV);

        resultBox.append(header, sysRow, cfRow);
      } catch (err) {
        showToast(err.message || "حدث خطأ أثناء الفحص");
      } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = "اختبار النطاق";
      }
    });

    $$(".copy-dns-btn").forEach((btn) => {
      btn.addEventListener("click", () =>
        copyText(btn.dataset.dns, `تم نسخ DNS: ${btn.dataset.dns}`)
      );
    });
  }

  // Live Domains Renderer & SSE Sync
  function renderLiveDomains(snapshot) {
    state.liveSnapshot = snapshot;
    const adguard = snapshot.adguard || {};
    const nextdns = snapshot.nextdns || {};
    const localCache = snapshot.local_cache || [];

    const agPill = $("#adguard-status-pill");
    if (agPill) {
      if (adguard.configured && !adguard.error) {
        agPill.className = "pill pill-success";
        agPill.textContent = "متصل محلياً (مزامنة كل الأجهزة)";
      } else if (adguard.configured && adguard.error) {
        agPill.className = "pill pill-danger";
        agPill.textContent = "غير متصل محلياً";
      } else {
        agPill.className = "pill pill-neutral";
        agPill.textContent = "غير مربوط";
      }
    }

    const ndPill = $("#nextdns-status-pill");
    if (ndPill) {
      if (nextdns.configured && !nextdns.error) {
        ndPill.className = "pill pill-success";
        ndPill.textContent = "متصل (مزامنة كل الأجهزة)";
      } else if (nextdns.configured && nextdns.error) {
        ndPill.className = "pill pill-danger";
        ndPill.textContent = "خطأ في الاتصال";
      } else {
        ndPill.className = "pill pill-neutral";
        ndPill.textContent = "غير مربوط";
      }
    }

    const combined = [];
    if (adguard.configured && Array.isArray(adguard.logs)) {
      adguard.logs.forEach((item) => {
        combined.push({
          domain: item.domain,
          source: `AdGuard المحلي (${item.device})`,
          status: item.status === "blocked" ? "blocked" : "allowed",
          time: item.timestamp ? item.timestamp.slice(11, 19) : "الآن",
        });
      });
    }
    if (nextdns.configured && Array.isArray(nextdns.logs)) {
      nextdns.logs.forEach((item) => {
        combined.push({
          domain: item.domain,
          source: `NextDNS (${item.device})`,
          status: item.status === "blocked" ? "blocked" : "allowed",
          time: item.timestamp ? item.timestamp.slice(11, 19) : "الآن",
        });
      });
    }
    localCache.forEach((item) => {
      combined.push({
        domain: item.domain,
        source: item.source || "الكمبيوتر المحلي",
        status: "resolved",
        time: "الذاكرة المحلية",
      });
    });

    $("#nav-live-count").textContent = String(combined.length);

    const query = state.domainFilter.trim().toLowerCase();
    const filtered = query
      ? combined.filter(
          (r) =>
            r.domain.toLowerCase().includes(query) ||
            r.source.toLowerCase().includes(query)
        )
      : combined;

    const container = $("#live-domains-container");
    if (!container) return;
    container.textContent = "";

    [adguard.error, nextdns.error].filter(Boolean).forEach((errMsg) => {
      const errBox = document.createElement("div");
      errBox.className = "alert alert-danger";
      errBox.textContent = errMsg;
      container.appendChild(errBox);
    });

    if (filtered.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-hint";
      empty.textContent = query
        ? "لا توجد نطاقات مطابقة لبحثك."
        : "لا توجد نطاقات مسجلة حالياً.";
      container.appendChild(empty);
      return;
    }

    const wrap = document.createElement("div");
    wrap.className = "table-wrap";
    const table = document.createElement("table");
    table.className = "devices-table";

    const thead = document.createElement("thead");
    thead.innerHTML =
      "<tr><th>النطاق / الموقع</th><th>المصدر / الجهاز</th><th>الحالة</th><th>الوقت</th></tr>";
    table.appendChild(thead);

    const tbody = document.createElement("tbody");
    filtered.slice(0, 80).forEach((row) => {
      const tr = document.createElement("tr");

      const tdDom = document.createElement("td");
      tdDom.className = "ltr-text";
      tdDom.textContent = row.domain;

      const tdSrc = document.createElement("td");
      tdSrc.textContent = row.source;

      const tdStatus = document.createElement("td");
      const pill = document.createElement("span");
      if (row.status === "blocked") {
        pill.className = "pill pill-danger";
        pill.textContent = "محجوب";
      } else if (row.status === "allowed") {
        pill.className = "pill pill-success";
        pill.textContent = "مسموح";
      } else {
        pill.className = "pill pill-info";
        pill.textContent = "مرصود محلياً";
      }
      tdStatus.appendChild(pill);

      const tdTime = document.createElement("td");
      tdTime.className = "ltr-text";
      tdTime.textContent = row.time;

      tr.append(tdDom, tdSrc, tdStatus, tdTime);
      tbody.appendChild(tr);
    });

    table.appendChild(tbody);
    wrap.appendChild(table);
    container.appendChild(wrap);
  }

  function initAdGuardConfig() {
    const form = $("#adguard-config-form");
    const urlInput = $("#adguard-url");
    const userInput = $("#adguard-username");
    const passInput = $("#adguard-password");
    const saveBtn = $("#save-adguard-btn");
    if (!form) return;

    fetch("/api/adguard/config")
      .then((r) => r.json())
      .then((cfg) => {
        if (cfg.url) urlInput.value = cfg.url;
        if (cfg.username) userInput.value = cfg.username;
        if (cfg.has_password) passInput.placeholder = "•••••• (محفوظ)";
      })
      .catch(() => {});

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      saveBtn.disabled = true;
      try {
        const res = await fetch("/api/adguard/config", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            url: urlInput.value.trim(),
            username: userInput.value.trim(),
            password: passInput.value,
          }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "فشل حفظ الإعدادات");
        showToast("تم حفظ إعدادات AdGuard Home وتفعيل المزامنة المحلية");
        const snapRes = await fetch("/api/live/domains");
        if (snapRes.ok) renderLiveDomains(await snapRes.json());
      } catch (err) {
        showToast(err.message || "تعذر الحفظ");
      } finally {
        saveBtn.disabled = false;
      }
    });
  }

  function initNextDnsConfig() {
    const form = $("#nextdns-config-form");
    const pidInput = $("#nextdns-profile-id");
    const keyInput = $("#nextdns-api-key");
    const saveBtn = $("#save-nextdns-btn");
    if (!form) return;

    fetch("/api/nextdns/config")
      .then((r) => r.json())
      .then((cfg) => {
        if (cfg.profile_id) pidInput.value = cfg.profile_id;
        if (cfg.has_api_key) keyInput.placeholder = "•••••••• (محفوظ)";
      })
      .catch(() => {});

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      saveBtn.disabled = true;
      try {
        const res = await fetch("/api/nextdns/config", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            profile_id: pidInput.value.trim(),
            api_key: keyInput.value.trim(),
          }),
        });
        if (!res.ok) throw new Error("فشل حفظ الإعدادات");
        showToast("تم حفظ إعدادات NextDNS وتفعيل المزامنة");
        const snapRes = await fetch("/api/live/domains");
        if (snapRes.ok) renderLiveDomains(await snapRes.json());
      } catch (err) {
        showToast(err.message || "تعذر الحفظ");
      } finally {
        saveBtn.disabled = false;
      }
    });

    const filterInput = $("#live-domain-filter");
    if (filterInput) {
      filterInput.addEventListener("input", () => {
        state.domainFilter = filterInput.value;
        if (state.liveSnapshot) renderLiveDomains(state.liveSnapshot);
      });
    }
  }

  function initLiveStream() {
    const pill = $("#live-sync-pill");
    const textEl = $("#live-sync-text");
    let firstNetworkEvent = true;

    const es = new EventSource("/api/stream");
    es.onopen = () => {
      if (pill && textEl) {
        pill.className = "pill pill-success live-pill";
        textEl.textContent = "مزامنة لحظية نشطة";
      }
    };

    es.addEventListener("network_changed", (ev) => {
      try {
        const data = JSON.parse(ev.data);
        if (data.overview) renderOverview(data.overview);
        if (data.devices) renderDevices(data.devices);
        if (!firstNetworkEvent) {
          showToast("تم اكتشاف تبديل الشبكة وتحديث البيانات تلقائياً");
        }
        firstNetworkEvent = false;
      } catch {}
    });

    es.addEventListener("domains_update", (ev) => {
      try {
        const snapshot = JSON.parse(ev.data);
        renderLiveDomains(snapshot);
      } catch {}
    });

    es.onerror = () => {
      if (pill && textEl) {
        pill.className = "pill pill-warning live-pill";
        textEl.textContent = "إعادة الاتصال...";
      }
    };
  }

  function initRouterAuth() {
    const form = $("#router-auth-form");
    const userInput = $("#router-user-input");
    const passInput = $("#router-pass-input");
    const autoCheck = $("#router-auto-connect");
    const saveBtn = $("#save-router-auth-btn");
    const testBtn = $("#test-router-auth-btn");
    const pill = $("#router-auth-pill");
    const statusEl = $("#router-auth-status");
    if (!form) return;

    async function runRouterConnect(silent = false) {
      if (testBtn) testBtn.disabled = true;
      if (pill) {
        pill.className = "pill pill-neutral";
        pill.textContent = "جاري الاتصال...";
      }
      try {
        const res = await fetch("/api/router/connect", { method: "POST" });
        const data = await res.json();
        if (data.connected) {
          pill.className = "pill pill-success";
          pill.textContent = `متصل تلقائياً (${data.router_type || "Router"})`;
          statusEl.hidden = false;
          statusEl.textContent = data.message;
          if (!silent) showToast(data.message);
        } else {
          pill.className = "pill pill-warning";
          pill.textContent = "غير متصل";
          statusEl.hidden = false;
          statusEl.textContent = data.message || "تعذر الاتصال التلقائي بالراوتر.";
          if (!silent) showToast(statusEl.textContent);
        }
      } catch {
        pill.className = "pill pill-danger";
        pill.textContent = "خطأ في الاتصال";
      } finally {
        if (testBtn) testBtn.disabled = false;
      }
    }

    fetch("/api/router/config")
      .then((r) => r.json())
      .then((cfg) => {
        if (cfg.username) userInput.value = cfg.username;
        if (cfg.has_password) passInput.placeholder = "•••••••• (محفوظ)";
        autoCheck.checked = Boolean(cfg.auto_connect);
        if (cfg.auto_connect && cfg.username && cfg.has_password) {
          runRouterConnect(true);
        }
      })
      .catch(() => {});

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      saveBtn.disabled = true;
      try {
        const res = await fetch("/api/router/config", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            router_ip: state.overview?.gateway_ip || "",
            username: userInput.value.trim(),
            password: passInput.value,
            auto_connect: autoCheck.checked,
          }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "فشل الحفظ");
        showToast("تم حفظ بيانات الراوتر وتفعيل الاتصال التلقائي");
        if (autoCheck.checked) {
          await runRouterConnect(false);
        }
      } catch (err) {
        showToast(err.message || "تعذر الحفظ");
      } finally {
        saveBtn.disabled = false;
      }
    });

    if (testBtn) {
      testBtn.addEventListener("click", () => runRouterConnect(false));
    }
  }

  function initLicense() {
    const form = $("#license-form");
    const keyInput = $("#license-key-input");
    const btn = $("#activate-license-btn");
    const pill = $("#license-status-pill");
    const planEl = $("#license-plan-name");
    if (!form) return;

    function applyLicenseUI(lic) {
      if (lic.activated) {
        pill.className = "pill pill-success";
        pill.textContent = "مفعّل (Pro)";
        planEl.textContent = `${lic.plan} (${lic.key_masked})`;
      } else {
        pill.className = "pill pill-neutral";
        pill.textContent = "النسخة القياسية";
        planEl.textContent = lic.plan || "النسخة القياسية";
      }
    }

    fetch("/api/license")
      .then((r) => r.json())
      .then(applyLicenseUI)
      .catch(() => {});

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      btn.disabled = true;
      try {
        const res = await fetch("/api/license", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ key: keyInput.value.trim() }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "فشل التفعيل");
        applyLicenseUI(data);
        keyInput.value = "";
        showToast("تم تفعيل نسخة NetShield Family Pro بنجاح!");
      } catch (err) {
        showToast(err.message || "تعذر التفعيل");
      } finally {
        btn.disabled = false;
      }
    });
  }

  // Init
  document.addEventListener("DOMContentLoaded", () => {
    initTheme();
    initNavigation();
    initTabs();
    initDnsTester();
    initAdGuardConfig();
    initNextDnsConfig();
    initRouterAuth();
    initLicense();

    const printBtn = $("#print-report-btn");
    if (printBtn) {
      printBtn.addEventListener("click", () => window.print());
    }

    $("#rescan-btn").addEventListener("click", () => loadAll(true));
    $("#retry-overview-btn").addEventListener("click", () => loadAll(true));
    $("#refresh-devices-btn").addEventListener("click", () => loadAll(true));

    const shutdownBtn = $("#shutdown-app-btn");
    if (shutdownBtn) {
      shutdownBtn.addEventListener("click", async () => {
        shutdownBtn.disabled = true;
        try {
          await fetch("/api/shutdown", { method: "POST" });
          showToast("تم إيقاف البرنامج بنجاح. يمكنك إغلاق النافذة الآن.");
          setTimeout(() => window.close(), 500);
        } catch {
          showToast("تعذر إرسال أمر الإيقاف.");
          shutdownBtn.disabled = false;
        }
      });
    }

    loadAll(false);
    initLiveStream();
  });
})();

function hasI18n() {
  return typeof window !== 'undefined' && window.NEMI18n && typeof window.NEMI18n.t === 'function';
}

function formatNum(value) {
  if (typeof window !== 'undefined' && window.NEMI18n && typeof window.NEMI18n.formatNumber === 'function') {
    return window.NEMI18n.formatNumber(value);
  }
  return String(value);
}

/**
 * Lay mau sac bieu do dong bo voi Design Tokens cua Theme hien tai (Light / Dark).
 *
 * @returns {Object} Bang mau sac bieu do tuong thich WCAG AA.
 */
function getThemeChartConfig() {
  const isDark = typeof document !== 'undefined' && document.documentElement.getAttribute('data-theme') === 'dark';
  return {
    isDark: isDark,
    donutBorder: isDark ? '#16181A' : '#FFFFFF',
    axisTicks: isDark ? '#9E9B93' : '#5F5B53',
    axisBorder: isDark ? '#272A2E' : '#E7E4DC',
    gridLines: isDark ? 'rgba(255, 255, 255, 0.08)' : '#EFECE5',
    tooltipBg: isDark ? '#1C1E20' : '#121212',
    tooltipTitle: isDark ? '#F1F0EB' : '#FFFFFF',
    tooltipBody: isDark ? '#E2E0D8' : '#FFFFFF'
  };
}

/**
 * CHART.JS INTEGRATION MODULE
 * Pure Vanilla ES6+ wrapper managing responsive Network Event Management visual analytics
 */

let severityDonutInstance = null;
let hourlyBarInstance = null;
let sparklineInstance = null;

/**
 * Hủy toàn bộ các thể hiện (instances) của Chart.js đang hoạt động trên màn hình Overview.
 * 
 * BẮT BUỘC gọi hàm này trước khi HTMX swap trang hoặc khởi tạo lại canvas nhằm triệt tiêu
 * hoàn toàn nguy cơ rò rỉ bộ nhớ (memory leak) và lỗi "Canvas is already in use by chart with id X".
 *
 * @returns {void}
 */
export function destroyOverviewCharts() {
  if (severityDonutInstance) {
    severityDonutInstance.destroy();
    severityDonutInstance = null;
  }
  if (hourlyBarInstance) {
    hourlyBarInstance.destroy();
    hourlyBarInstance = null;
  }
  if (sparklineInstance) {
    sparklineInstance.destroy();
    sparklineInstance = null;
  }
}

/**
 * Khởi tạo hoặc vẽ mới toàn bộ các biểu đồ phân tích thị giác của trang Overview.
 * Bao gồm: Severity Mix Doughnut Chart, 24-Hour Stacked Bar Chart, và Sparkline KPI.
 *
 * @param {Object|null} data - Bộ dữ liệu tùy chọn từ backend hoặc DOM dataset.
 * @returns {void}
 */
export function initOverviewCharts(data = null) {
  // If Chart library is not loaded yet, abort gracefully
  if (typeof Chart === 'undefined') {
    console.warn('Chart.js not loaded');
    return;
  }

  // Đồng bộ devicePixelRatio tự nhiên của thiết bị để ngăn ngừa lệch tọa độ canvas trên màn hình Retina/High-DPI
  Chart.defaults.devicePixelRatio = (typeof window !== 'undefined' && window.devicePixelRatio) || 1;

  destroyOverviewCharts();

  const themeCfg = getThemeChartConfig();

  // 1. Severity Mix Donut Chart
  const donutCanvas = document.getElementById('severityDonutChart');
  if (donutCanvas) {
    const crit = data?.crit ?? (parseInt(document.getElementById('ov-kpi-crit')?.textContent, 10) || 0);
    const high = data?.high ?? (parseInt(document.getElementById('ov-kpi-high')?.textContent, 10) || 0);
    const med = data?.med ?? (parseInt(document.getElementById('ov-kpi-med')?.textContent, 10) || 0);
    const low = data?.low ?? (parseInt(document.getElementById('ov-kpi-low')?.textContent, 10) || 0);
    const total = data?.total ?? (parseInt(document.getElementById('ov-kpi-total')?.textContent, 10) || (crit + high + med + low));

    // Update center metric text if present
    const totalEl = document.getElementById('ov-donut-total');
    if (totalEl) totalEl.textContent = formatNum(total);

    // Center metric element
    const centerMetricEl = donutCanvas.parentElement?.querySelector('.donut-center-metric');

    severityDonutInstance = new Chart(donutCanvas, {
      type: 'doughnut',
      data: {
        labels: ['Critical', 'High', 'Medium', 'Low'],
        datasets: [{
          data: [crit, high, med, low],
          backgroundColor: ['#D92D20', '#DC6803', '#EAB308', '#2F6FE4'],
          borderWidth: 2,
          borderColor: themeCfg.donutBorder,
          hoverBorderColor: themeCfg.donutBorder,
          hoverOffset: 4
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: true,
        aspectRatio: 1,
        cutout: '76%',
        onHover: (event, activeElements) => {
          if (centerMetricEl) {
            // Fade out center metric when hovering over a slice so tooltip never clashes
            centerMetricEl.style.opacity = (activeElements && activeElements.length > 0) ? '0' : '1';
          }
        },
        plugins: {
          legend: {
            display: false
          },
          tooltip: {
            backgroundColor: '#121212',
            titleFont: { family: 'Inter', size: 12, weight: '600' },
            bodyFont: { family: 'Inter', size: 12 },
            padding: 8,
            cornerRadius: 6,
            boxPadding: 4,
            callbacks: {
              title: function(items) {
                return items[0]?.label || '';
              },
              label: function(context) {
                const val = context.raw || 0;
                const pct = total > 0 ? Math.round((val / total) * 100) : 0;
                const msg = hasI18n()
                  ? window.NEMI18n.t('charts.donut.tooltip_alerts', { count: formatNum(val), pct })
                  : `${val} alerts (${pct}%)`;
                return ` ${msg}`;
              }
            }
          }
        },
        animation: {
          duration: (typeof window !== 'undefined' && window.innerWidth < 768) ? 100 : 350,
          easing: 'easeOutQuart'
        }
      }
    });

    // Ensure center metric is always restored when mouse leaves canvas
    donutCanvas.onmouseleave = () => {
      if (centerMetricEl) centerMetricEl.style.opacity = '1';
    };
  }

  // 2. Alert Distribution Stacked Bar Chart (Req 6: 1h / 24h / 7d filter aware, Critical bottom -> High -> Med -> Low)
  const barCanvas = document.getElementById('hourlyBarChart');
  if (barCanvas) {
    const tabEl = document.getElementById('tab-overview');
    const win = tabEl?.getAttribute('data-window') ||
                document.querySelector('.segmented-pill-btn.active')?.textContent.trim() || '24h';

    let labels = [];
    let countSlots = 24;
    let critData = [];
    let highData = [];
    let medData = [];
    let lowData = [];

    if (win === '1h') {
      countSlots = 12; // 12 x 5-minute slots
      labels = Array.from({ length: countSlots }, (_, i) => {
        if (i === 0) return hasI18n() ? window.NEMI18n.t('charts.axis.1h_ago') : '1h ago';
        if (i === 6) return hasI18n() ? window.NEMI18n.t('charts.axis.30m') : '30m';
        if (i === countSlots - 1) return hasI18n() ? window.NEMI18n.t('charts.axis.now') : 'now';
        return '';
      });
      critData = Array(countSlots).fill(0);
      highData = Array(countSlots).fill(0);
      medData = Array(countSlots).fill(0);
      lowData = Array(countSlots).fill(0);
      critData[countSlots - 1] = 1;
      critData[countSlots - 2] = 1;
      highData[countSlots - 1] = 1;
    } else if (win === '7d') {
      countSlots = 7; // 7 days
      labels = Array.from({ length: countSlots }, (_, i) => {
        if (i === 0) return hasI18n() ? window.NEMI18n.t('charts.axis.7d_ago') : '7d ago';
        if (i === 3) return hasI18n() ? window.NEMI18n.t('charts.axis.3_5d') : '3.5d';
        if (i === countSlots - 1) return hasI18n() ? window.NEMI18n.t('charts.axis.now') : 'now';
        return '';
      });
      critData = Array(countSlots).fill(0);
      highData = Array(countSlots).fill(0);
      medData = Array(countSlots).fill(0);
      lowData = Array(countSlots).fill(0);
      critData[6] = 2;
      highData[6] = 1;
      highData[5] = 2;
      medData[5] = 1;
    } else {
      // 24h default (Req 6: Nhãn trục X: "24h ago | 12h | now")
      countSlots = 24;
      labels = Array.from({ length: countSlots }, (_, i) => {
        if (i === 0) return hasI18n() ? window.NEMI18n.t('charts.axis.24h_ago') : '24h ago';
        if (i === 12) return hasI18n() ? window.NEMI18n.t('charts.axis.12h') : '12h';
        if (i === countSlots - 1) return hasI18n() ? window.NEMI18n.t('charts.axis.now') : 'now';
        return '';
      });
      critData = Array(countSlots).fill(0);
      highData = Array(countSlots).fill(0);
      medData = Array(countSlots).fill(0);
      lowData = Array(countSlots).fill(0);
      critData[23] = 2; // EVT-099, EVT-095
      highData[23] = 1; // EVT-092
      highData[21] = 1; // EVT-089
      highData[17] = 1; // EVT-084
      medData[20] = 1;  // EVT-079
    }

    // Use server-bucketed series when UPSTREAM_API_URL or GNS3 fixture profile supplies live buckets
    if (barCanvas.dataset && barCanvas.dataset.hourlySeries) {
      try {
        const parsed = JSON.parse(barCanvas.dataset.hourlySeries);
        const validBucket = (arr) =>
          Array.isArray(arr) && arr.length === countSlots && arr.every((v) => Number.isFinite(Number(v)));
        if (parsed && validBucket(parsed.crit) && validBucket(parsed.high) && validBucket(parsed.med) && validBucket(parsed.low)) {
          critData = parsed.crit.map((v) => Number(v) || 0);
          highData = parsed.high.map((v) => Number(v) || 0);
          medData = parsed.med.map((v) => Number(v) || 0);
          lowData = parsed.low.map((v) => Number(v) || 0);
        }
      } catch (_err) {
        // Ignore malformed server payload and keep standalone fallback bars
      }
    }

    // Stack order (Req 6: Critical dưới cùng, rồi High, Medium, Low)
    hourlyBarInstance = new Chart(barCanvas, {
      type: 'bar',
      data: {
        labels: labels,
        datasets: [
          {
            label: 'Critical',
            data: critData,
            backgroundColor: '#D92D20',
            borderRadius: { topLeft: 4, topRight: 4 },
            borderSkipped: false,
            barThickness: 15
          },
          {
            label: 'High',
            data: highData,
            backgroundColor: '#DC6803',
            borderRadius: { topLeft: 4, topRight: 4 },
            borderSkipped: false,
            barThickness: 15
          },
          {
            label: 'Medium',
            data: medData,
            backgroundColor: '#EAB308',
            borderRadius: { topLeft: 4, topRight: 4 },
            borderSkipped: false,
            barThickness: 15
          },
          {
            label: 'Low',
            data: lowData,
            backgroundColor: '#2F6FE4',
            borderRadius: { topLeft: 4, topRight: 4 },
            borderSkipped: false,
            barThickness: 15
          }
        ]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
          x: {
            stacked: true,
            grid: { display: false },
            ticks: {
              color: themeCfg.axisTicks,
              font: { family: 'Inter', size: 11 },
              maxRotation: 0,
              autoSkip: false
            },
            border: { color: themeCfg.axisBorder }
          },
          y: {
            stacked: true,
            beginAtZero: true,
            max: 4,
            grid: {
              color: '#EFECE5',
              drawTicks: false
            },
            ticks: {
              stepSize: 1,
              color: '#5F5B53',
              font: { family: 'JetBrains Mono', size: 11 }
            },
            border: { display: false }
          }
        },
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: '#121212',
            titleFont: { family: 'Inter', size: 12, weight: '600' },
            bodyFont: { family: 'Inter', size: 12 },
            padding: 8,
            cornerRadius: 6,
            callbacks: {
              title: function(items) {
                const idx = items[0]?.dataIndex ?? 0;
                if (win === '1h') {
                  if (idx === countSlots - 1) {
                    return hasI18n() ? window.NEMI18n.t('charts.tooltip.last_5m') : 'Last 5 min';
                  }
                  const count = (countSlots - 1 - idx) * 5;
                  return hasI18n() ? window.NEMI18n.t('charts.tooltip.minutes_ago', { count }) : `${count}m ago`;
                }
                if (win === '7d') {
                  if (idx === countSlots - 1) {
                    return hasI18n() ? window.NEMI18n.t('charts.tooltip.today') : 'Today';
                  }
                  const count = countSlots - 1 - idx;
                  return hasI18n() ? window.NEMI18n.t('charts.tooltip.days_ago', { count }) : `${count}d ago`;
                }
                if (idx === 23) {
                  return hasI18n() ? window.NEMI18n.t('charts.tooltip.past_hour') : 'Past Hour';
                }
                const count = 24 - idx;
                return hasI18n() ? window.NEMI18n.t('charts.tooltip.hours_ago', { count }) : `${count}h ago`;
              }
            }
          }
        },
        animation: {
          duration: (typeof window !== 'undefined' && window.innerWidth < 768) ? 100 : 300
        }
      }
    });
  }

  // 3. Mini KPI Sparkline Chart
  const sparklineCanvas = document.getElementById('kpiSparklineChart');
  if (sparklineCanvas) {
    const points = [1, 1, 2, 1, 3, 2, 4, 3, 5, 6];
    sparklineInstance = new Chart(sparklineCanvas, {
      type: 'line',
      data: {
        labels: points.map((_, i) => i),
        datasets: [{
          data: points,
          borderColor: '#121314',
          borderWidth: 2,
          pointRadius: 0,
          tension: 0.35,
          fill: false
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
          x: { display: false },
          y: { display: false }
        },
        plugins: {
          legend: { display: false },
          tooltip: { enabled: false }
        },
        animation: false
      }
    });
  }
}

window.initOverviewCharts = initOverviewCharts;
window.destroyOverviewCharts = destroyOverviewCharts;

// Lang nghe su kien chuyen doi Theme va ngon ngu de cap nhat lai bieu do Overview
if (typeof window !== 'undefined') {
  const reinitOverviewIfVisible = () => {
    const ovTab = document.getElementById('tab-overview');
    if (ovTab && (!ovTab.classList.contains('hidden') || ovTab.offsetParent !== null)) {
      initOverviewCharts();
    }
  };
  window.addEventListener('theme-changed', reinitOverviewIfVisible);
  window.addEventListener('nem:langchange', reinitOverviewIfVisible);
}

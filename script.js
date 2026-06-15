/* ═══════════════════════════════════════
   PhishGuard Landing Page — script.js
═══════════════════════════════════════ */

// ── NAVBAR SCROLL ──────────────────────
const navbar = document.getElementById('navbar');
window.addEventListener('scroll', () => {
    navbar.classList.toggle('scrolled', window.scrollY > 40);
});

// ── PARTICLES CANVAS ──────────────────
(function () {
    const canvas = document.getElementById('particles');
    const ctx = canvas.getContext('2d');
    let W, H, particles = [], raf;

    function resize() {
        W = canvas.width = window.innerWidth;
        H = canvas.height = window.innerHeight;
    }
    window.addEventListener('resize', resize);
    resize();

    const COLORS = ['rgba(0,229,255,', 'rgba(124,58,237,', 'rgba(52,211,153,'];

    function makeParticle() {
        const clr = COLORS[Math.floor(Math.random() * COLORS.length)];
        return {
            x: Math.random() * W,
            y: Math.random() * H,
            r: Math.random() * 1.5 + 0.3,
            vx: (Math.random() - 0.5) * 0.35,
            vy: (Math.random() - 0.5) * 0.35,
            a: Math.random() * 0.5 + 0.1,
            clr
        };
    }

    function init() {
        particles = [];
        const count = Math.min(Math.floor(W * H / 12000), 120);
        for (let i = 0; i < count; i++) particles.push(makeParticle());
    }

    function draw() {
        ctx.clearRect(0, 0, W, H);
        particles.forEach(p => {
            p.x += p.vx; p.y += p.vy;
            if (p.x < 0) p.x = W;
            if (p.x > W) p.x = 0;
            if (p.y < 0) p.y = H;
            if (p.y > H) p.y = 0;
            ctx.beginPath();
            ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
            ctx.fillStyle = p.clr + p.a + ')';
            ctx.fill();
        });

        // Connect nearby particles
        for (let i = 0; i < particles.length; i++) {
            for (let j = i + 1; j < particles.length; j++) {
                const dx = particles[i].x - particles[j].x;
                const dy = particles[i].y - particles[j].y;
                const dist = Math.sqrt(dx * dx + dy * dy);
                if (dist < 100) {
                    ctx.beginPath();
                    ctx.moveTo(particles[i].x, particles[i].y);
                    ctx.lineTo(particles[j].x, particles[j].y);
                    ctx.strokeStyle = `rgba(0,229,255,${0.06 * (1 - dist / 100)})`;
                    ctx.lineWidth = 0.5;
                    ctx.stroke();
                }
            }
        }
        raf = requestAnimationFrame(draw);
    }

    window.addEventListener('resize', () => { resize(); init(); });
    init();
    draw();
})();

// ── ANIMATED STAT COUNTERS ─────────────
function animateCounter(el) {
    const target = parseFloat(el.dataset.target);
    const dec = parseInt(el.dataset.dec ?? '0');
    const duration = 2000;
    const start = performance.now();

    function step(now) {
        const t = Math.min((now - start) / duration, 1);
        const val = target * easeOut(t);
        el.textContent = dec === 0
            ? Math.floor(val).toLocaleString()
            : val.toFixed(dec);
        if (t < 1) requestAnimationFrame(step);
        else el.textContent = dec === 0
            ? target.toLocaleString()
            : target.toFixed(dec);
    }
    requestAnimationFrame(step);
}

function easeOut(t) { return 1 - Math.pow(1 - t, 3); }

// Trigger on scroll into view
const statNums = document.querySelectorAll('.stat-num');
const io = new IntersectionObserver((entries) => {
    entries.forEach(entry => {
        if (entry.isIntersecting) {
            animateCounter(entry.target);
            io.unobserve(entry.target);
        }
    });
}, { threshold: 0.5 });
statNums.forEach(el => io.observe(el));

// ── SCROLL REVEAL ──────────────────────
const revealEls = document.querySelectorAll(
    '.feature-card, .how-step, .metric-tile, .stats-card, .university-card, .download-card'
);
const revealObs = new IntersectionObserver((entries) => {
    entries.forEach((entry, i) => {
        if (entry.isIntersecting) {
            setTimeout(() => {
                entry.target.style.opacity = '1';
                entry.target.style.transform = 'translateY(0)';
            }, i * 80);
            revealObs.unobserve(entry.target);
        }
    });
}, { threshold: 0.1 });

revealEls.forEach(el => {
    el.style.opacity = '0';
    el.style.transform = 'translateY(24px)';
    el.style.transition = 'opacity .6s ease, transform .6s ease';
    revealObs.observe(el);
});

// ── MOBILE BURGER ──────────────────────
const burger = document.getElementById('burger');
const navLinks = document.querySelector('.nav-links');
const btnNav = document.querySelector('.btn-nav');

burger?.addEventListener('click', () => {
    const open = navLinks.style.display === 'flex';
    if (open) {
        navLinks.style.display = '';
        if (btnNav) btnNav.style.display = '';
    } else {
        Object.assign(navLinks.style, {
            display: 'flex', flexDirection: 'column',
            position: 'absolute', top: '60px', left: '0',
            width: '100%', background: 'rgba(5,5,16,.96)',
            padding: '20px', gap: '16px',
            backdropFilter: 'blur(20px)',
            borderBottom: '1px solid rgba(255,255,255,.08)'
        });
        if (btnNav) btnNav.style.display = 'block';
    }
});

// ── SMOOTH DOWNLOAD BTN FX ─────────────
document.querySelectorAll('#hero-dl-btn, #main-dl-btn').forEach(btn => {
    btn.addEventListener('click', () => {
        btn.textContent = '⬇ Downloading...';
        setTimeout(() => {
            btn.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2v13m0 0l-4-4m4 4l4-4M2 20h20"/></svg> Download PhishGuard Extension';
        }, 2000);
    });
});

// ── CURSOR GLOW ────────────────────────
(function () {
    const glow = document.createElement('div');
    Object.assign(glow.style, {
        position: 'fixed', width: '300px', height: '300px',
        pointerEvents: 'none', zIndex: '0',
        borderRadius: '50%',
        background: 'radial-gradient(circle, rgba(0,229,255,0.04) 0%, transparent 70%)',
        transform: 'translate(-50%,-50%)',
        transition: 'left .15s ease, top .15s ease',
    });
    document.body.appendChild(glow);

    window.addEventListener('mousemove', e => {
        glow.style.left = e.clientX + 'px';
        glow.style.top = e.clientY + 'px';
    });
})();

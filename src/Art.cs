using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;

class Art
{
    static readonly Color Ink = Color.FromArgb(240, 242, 246);
    static readonly Color Bg = Color.FromArgb(23, 24, 28);
    static readonly Color Accent = Color.FromArgb(226, 55, 52);

    static Graphics Prepare(Bitmap bmp)
    {
        var g = Graphics.FromImage(bmp);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.PixelOffsetMode = PixelOffsetMode.HighQuality;
        g.InterpolationMode = InterpolationMode.HighQualityBicubic;
        return g;
    }

    // точки кубической кривой
    static PointF[] Cubic(PointF p0, PointF p1, PointF p2, PointF p3, int steps)
    {
        var pts = new PointF[steps + 1];
        for (int i = 0; i <= steps; i++)
        {
            float t = (float)i / steps, u = 1 - t;
            pts[i] = new PointF(
                u * u * u * p0.X + 3 * u * u * t * p1.X + 3 * u * t * t * p2.X + t * t * t * p3.X,
                u * u * u * p0.Y + 3 * u * u * t * p1.Y + 3 * u * t * t * p2.Y + t * t * t * p3.Y);
        }
        return pts;
    }

    static float Dist(PointF a, PointF b)
    {
        float dx = b.X - a.X, dy = b.Y - a.Y;
        return (float)Math.Sqrt(dx * dx + dy * dy);
    }

    static float Length(PointF[] pts)
    {
        float sum = 0;
        for (int i = 0; i < pts.Length - 1; i++) sum += Dist(pts[i], pts[i + 1]);
        return sum;
    }

    static void DrawPolyline(Graphics g, PointF[] pts, Pen pen)
    {
        for (int i = 0; i < pts.Length - 1; i++) g.DrawLine(pen, pts[i], pts[i + 1]);
    }

    // один прямоугольный штрих (шпала) вдоль касательной кривой
    static void DrawRectMark(Graphics g, PointF center, float tx, float ty, float offset, float width, float height)
    {
        float nx = -ty, ny = tx;
        float cx = center.X + nx * offset;
        float cy = center.Y + ny * offset;
        float angle = (float)(Math.Atan2(ty, tx) * 180.0 / Math.PI);

        var state = g.Save();
        g.TranslateTransform(cx, cy);
        g.RotateTransform(angle);
        using (var brush = new SolidBrush(Ink))
            g.FillRectangle(brush, -width / 2f, -height / 2f, width, height);
        g.Restore(state);
    }

    // точка и единичная касательная на полилинии по координате X
    static bool SampleAtX(PointF[] pts, float targetX, out PointF pos, out float tx, out float ty)
    {
        for (int i = 0; i < pts.Length - 1; i++)
        {
            PointF a = pts[i], b = pts[i + 1];
            if ((a.X <= targetX && targetX <= b.X) || (b.X <= targetX && targetX <= a.X))
            {
                float dx = b.X - a.X, dy = b.Y - a.Y;
                float t = Math.Abs(dx) < 0.001f ? 0f : (targetX - a.X) / dx;
                pos = new PointF(a.X + dx * t, a.Y + dy * t);
                float len = (float)Math.Sqrt(dx * dx + dy * dy);
                tx = len > 0.001f ? dx / len : 1f;
                ty = len > 0.001f ? dy / len : 0f;
                return true;
            }
        }
        pos = PointF.Empty; tx = 1f; ty = 0f;
        return false;
    }

    // высокая арка (похожа на глаз): ровные срезы снизу, ножки разной длины
    static void DrawArch(Graphics g, float cx, float top, float width, float leftBottom, float rightBottom, float thickness)
    {
        float r = width / 2f;
        using (var path = new GraphicsPath())
        {
            path.AddLine(cx - r, leftBottom, cx - r, top + r);
            path.AddArc(cx - r, top, width, width, 180, 180);
            path.AddLine(cx + r, top + r, cx + r, rightBottom);

            using (var pen = new Pen(Ink, thickness) { StartCap = LineCap.Flat, EndCap = LineCap.Flat, LineJoin = LineJoin.Round })
                g.DrawPath(pen, path);
        }
    }

    // весь рисунок шапки; рисуется в системе координат 1610x516
    static void DrawHeaderArt(Graphics g)
    {
        float archStroke = 30f;
        float roadStroke = 34f;
        float mainY = 352f;
        float splitX = 655f;

        // 1. Основная дорога и развилка (верхний и нижний «усы»)
        var upper = Cubic(
            new PointF(splitX, mainY),
            new PointF(750, mainY),
            new PointF(824, 336),
            new PointF(874, 276), 48);

        var lowerA = Cubic(
            new PointF(splitX, mainY),
            new PointF(795, mainY),
            new PointF(935, 434),
            new PointF(1140, 434), 48);

        var lowerB = Cubic(
            new PointF(1140, 434),
            new PointF(1285, 434),
            new PointF(1368, 410),
            new PointF(1418, 338), 48);

        var lower = new PointF[lowerA.Length + lowerB.Length - 1];
        Array.Copy(lowerA, 0, lower, 0, lowerA.Length);
        Array.Copy(lowerB, 1, lower, lowerA.Length, lowerB.Length - 1);

        using (var roadPen = new Pen(Ink, roadStroke) { StartCap = LineCap.Flat, EndCap = LineCap.Flat, LineJoin = LineJoin.Round })
        {
            g.DrawLine(roadPen, 16f, mainY, splitX + 4f, mainY);
            g.DrawLines(roadPen, upper);
            g.DrawLines(roadPen, lower);
        }

        // 2. Прямоугольные штрихи вдоль прямой части дороги
        float markW = 54f, markH = 26f, markOff = 47f;
        float[] mainXs = new[] { 44f, 164f, 284f, 404f, 524f, 644f };
        foreach (float x in mainXs)
        {
            DrawRectMark(g, new PointF(x, mainY), 1f, 0f, -markOff, markW, markH);
            DrawRectMark(g, new PointF(x, mainY), 1f, 0f, markOff, markW, markH);
        }

        // 3. Три пары прямоугольных штрихов в прогибе между арками
        float[] valleyXs = new[] { 985f, 1102f, 1218f };
        foreach (float x in valleyXs)
        {
            PointF pt; float tx, ty;
            if (SampleAtX(lower, x, out pt, out tx, out ty))
            {
                DrawRectMark(g, pt, tx, ty, -markOff, markW, markH);
                DrawRectMark(g, pt, tx, ty, markOff, markW, markH);
            }
        }

        // 4. Две высокие симметричные арки («глаза») на одном уровне сверху;
        // ножки обрываются с чистым зазором над дорогой, не пересекая её
        DrawArch(g, 902f, 34f, 236f, 294f, 322f, archStroke);
        DrawArch(g, 1445f, 34f, 236f, 372f, 446f, archStroke);
    }

    static void RenderHeader(string path)
    {
        int w = 1610, h = 516;
        using (var bmp = new Bitmap(w, h, PixelFormat.Format32bppArgb))
        {
            var g = Prepare(bmp);
            g.Clear(Color.Transparent);
            DrawHeaderArt(g);

            g.Dispose();
            bmp.Save(path, ImageFormat.Png);
        }
    }

    // тот же мотив, но скомпонованный под квадрат: два тоннеля + развилка
    static void DrawIconArt(Graphics g, bool detailed)
    {
        float mainY = 690f;
        float splitX = 330f;

        var upper = Cubic(
            new PointF(splitX, mainY),
            new PointF(400, mainY),
            new PointF(462, 640),
            new PointF(505, 585), 40);

        var lowerA = Cubic(
            new PointF(splitX, mainY),
            new PointF(430, mainY),
            new PointF(560, 806),
            new PointF(700, 800), 40);

        var lowerB = Cubic(
            new PointF(700, 800),
            new PointF(760, 796),
            new PointF(790, 760),
            new PointF(806, 706), 40);

        var lower = new PointF[lowerA.Length + lowerB.Length - 1];
        Array.Copy(lowerA, 0, lower, 0, lowerA.Length);
        Array.Copy(lowerB, 1, lower, lowerA.Length, lowerB.Length - 1);

        float roadW = detailed ? 30f : 44f;
        using (var roadPen = new Pen(Ink, roadW) { StartCap = LineCap.Flat, EndCap = LineCap.Flat, LineJoin = LineJoin.Round })
        {
            g.DrawLine(roadPen, 18f, mainY, splitX + 4f, mainY);
            g.DrawLines(roadPen, upper);
            g.DrawLines(roadPen, lower);
        }

        if (!detailed)
        {
            DrawArch(g, 520f, 206f, 272f, 556f, 592f, 40f);
            DrawArch(g, 830f, 206f, 272f, 640f, 762f, 40f);
            return;
        }

        float markW = 46f, markH = 22f, markOff = 40f;
        foreach (float x in new[] { 60f, 180f, 300f })
        {
            DrawRectMark(g, new PointF(x, mainY), 1f, 0f, -markOff, markW, markH);
            DrawRectMark(g, new PointF(x, mainY), 1f, 0f, markOff, markW, markH);
        }

        foreach (float x in new[] { 636f, 726f })
        {
            PointF pt; float tx, ty;
            if (SampleAtX(lower, x, out pt, out tx, out ty))
            {
                DrawRectMark(g, pt, tx, ty, -markOff, markW, markH);
                DrawRectMark(g, pt, tx, ty, markOff, markW, markH);
            }
        }

        DrawArch(g, 520f, 206f, 272f, 556f, 592f, 30f);
        DrawArch(g, 830f, 206f, 272f, 640f, 762f, 30f);
    }

    static void PaintIcon(Graphics g, float s)
    {
        using (var bg = RoundedRect(0, 0, s, s, s * 0.21f))
        using (var bgBrush = new LinearGradientBrush(new PointF(0, 0), new PointF(s, s), Color.FromArgb(38, 40, 48), Color.FromArgb(13, 14, 18)))
            g.FillPath(bgBrush, bg);

        // рисунок нарисован в сетке 1024x1024; для мелких размеров приближаем кадр
        bool detailed = s >= 96f;
        float view, ox, oy;

        if (detailed) { view = 1024f; ox = 0f; oy = 0f; }
        else if (s <= 32f) { view = 790f; ox = 268f; oy = 120f; }
        else { view = 940f; ox = 190f; oy = 96f; }

        var state = g.Save();
        g.ScaleTransform(s / view, s / view);
        g.TranslateTransform(-ox, -oy);
        DrawIconArt(g, detailed);
        g.Restore(state);
    }

    static GraphicsPath RoundedRect(float x, float y, float w, float h, float r)
    {
        var p = new GraphicsPath();
        float d = r * 2;
        p.AddArc(x, y, d, d, 180, 90);
        p.AddArc(x + w - d, y, d, d, 270, 90);
        p.AddArc(x + w - d, y + h - d, d, d, 0, 90);
        p.AddArc(x, y + h - d, d, d, 90, 90);
        p.CloseFigure();
        return p;
    }
    static void RenderIcon(string path, int size)
    {
        using (var bmp = new Bitmap(size, size, PixelFormat.Format32bppArgb))
        {
            using (var g = Prepare(bmp))
            {
                g.Clear(Color.Transparent);
                PaintIcon(g, size);
            }
            bmp.Save(path, ImageFormat.Png);
        }
    }

    static byte[] Dib(Bitmap bmp)
    {
        int w = bmp.Width, h = bmp.Height;
        using (var ms = new MemoryStream())
        using (var bw = new BinaryWriter(ms))
        {
            bw.Write((uint)40); bw.Write(w); bw.Write(h * 2);
            bw.Write((ushort)1); bw.Write((ushort)32);
            bw.Write((uint)0); bw.Write((uint)(w * h * 4));
            bw.Write(0); bw.Write(0); bw.Write((uint)0); bw.Write((uint)0);

            var data = bmp.LockBits(new Rectangle(0, 0, w, h), ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
            var bytes = new byte[data.Stride * h];
            System.Runtime.InteropServices.Marshal.Copy(data.Scan0, bytes, 0, bytes.Length);
            bmp.UnlockBits(data);

            for (int y = h - 1; y >= 0; y--) bw.Write(bytes, y * data.Stride, w * 4);
            int maskRow = ((w + 31) / 32) * 4;
            bw.Write(new byte[maskRow * h], 0, maskRow * h);
            bw.Flush();
            return ms.ToArray();
        }
    }

    static void BuildIco(string path, int[] sizes)
    {
        var frames = new List<byte[]>();
        foreach (var s in sizes)
        {
            using (var bmp = new Bitmap(s, s, PixelFormat.Format32bppArgb))
            {
                using (var g = Prepare(bmp))
                {
                    g.Clear(Color.Transparent);
                    PaintIcon(g, s);
                }

                // крупные кадры Windows ожидает в PNG — так и быстрее, и совместимее
                if (s >= 256)
                {
                    using (var ms = new MemoryStream())
                    {
                        bmp.Save(ms, ImageFormat.Png);
                        frames.Add(ms.ToArray());
                    }
                }
                else
                {
                    frames.Add(Dib(bmp));
                }
            }
        }

        using (var fs = File.Create(path))
        using (var bw = new BinaryWriter(fs))
        {
            bw.Write((ushort)0); bw.Write((ushort)1); bw.Write((ushort)sizes.Length);
            int offset = 6 + 16 * sizes.Length;
            for (int i = 0; i < sizes.Length; i++)
            {
                byte b = (byte)(sizes[i] >= 256 ? 0 : sizes[i]);
                bw.Write(b); bw.Write(b); bw.Write((byte)0); bw.Write((byte)0);
                bw.Write((ushort)1); bw.Write((ushort)32);
                bw.Write((uint)frames[i].Length); bw.Write((uint)offset);
                offset += frames[i].Length;
            }
            foreach (var f in frames) bw.Write(f);
        }
    }

    static void Main(string[] args)
    {
        string dir = args.Length > 0 ? args[0] : ".";
        RenderIcon(Path.Combine(dir, "icon.png"), 1024);
        RenderHeader(Path.Combine(dir, "header.png"));
        BuildIco(Path.Combine(dir, "app.ico"), new[] { 16, 24, 32, 48, 64, 128, 256 });
        Console.WriteLine("ok");
    }
}

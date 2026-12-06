package io.passwordsaver.demo;

import android.Manifest;
import android.app.Activity;
import android.content.pm.PackageManager;
import android.hardware.Camera;
import android.os.Bundle;
import android.view.*;
import android.widget.*;
import com.google.zxing.*;
import com.google.zxing.common.HybridBinarizer;
import io.passwordsaver.mobileapi.Flow;
import io.passwordsaver.mobileapi.Mobileapi;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import org.json.*;

/** Read-only snapshot demo. All pairing/verification runs in the portable Go core. */
public class MainActivity extends Activity implements SurfaceHolder.Callback {
  private final ExecutorService worker = Executors.newSingleThreadExecutor();
  private final AtomicBoolean decoding = new AtomicBoolean();
  private volatile int generation = 0;
  private volatile boolean active = false;
  private boolean scanning = false;
  private Flow flow;
  private Camera camera;
  private SurfaceView preview;
  private LinearLayout layout;
  private TextView status;
  private CopyStore copies;
  private final Object lifecycle = new Object();
  private long lastFrame = 0;

  @Override
  public void onCreate(Bundle state) {
    super.onCreate(state);
    getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
    copies = new CopyStore(getFilesDir());
  }

  private TextView text(String value, int size) {
    TextView v = new TextView(this);
    v.setText(value);
    v.setTextSize(size);
    v.setPadding(12, 12, 12, 12);
    layout.addView(v);
    return v;
  }

  private void screen(String title) {
    scanning = false;
    closeCamera();
    preview = null;
    layout = new LinearLayout(this);
    layout.setOrientation(LinearLayout.VERTICAL);
    layout.setPadding(20, 40, 20, 20);
    ScrollView scroll = new ScrollView(this);
    scroll.setFillViewport(true);
    scroll.addView(layout);
    setContentView(scroll);
    status = text(title, 24);
  }

  private void button(String label, Runnable action) {
    Button b = new Button(this);
    b.setText(label);
    b.setAllCaps(false);
    layout.addView(b);
    b.setOnClickListener(v -> action.run());
  }

  private void home() {
    screen("PasswordSaver · копия для чтения");
    text(
        "Сканируйте приглашение с разблокированного Windows. Сверьте полный отпечаток на двух"
            + " экранах. Пароли в этой демонстрации не показываются.",
        16);
    button("Сканировать QR", this::scan);
    if (copies.exists()) button("Открыть сохранённую копию", this::openSaved);
    button(
        "Проверка Go",
        () ->
            worker.execute(
                () -> {
                  try {
                    String result = Mobileapi.probe();
                    runOnUiThread(
                        () -> {
                          if (active) status.setText(result);
                        });
                  } catch (Exception e) {
                    runOnUiThread(
                        () -> {
                          if (active) status.setText("Go: ошибка проверки");
                        });
                  }
                }));
  }

  private void scan() {
    cancelFlow();
    screen("Сканирование");
    scanning = true;
    text("Наведите заднюю камеру на QR в окне «Передать на телефон» на Windows.", 16);
    preview = new SurfaceView(this);
    layout.addView(preview, new LinearLayout.LayoutParams(-1, 900));
    preview.getHolder().addCallback(this);
    button(
        "Отмена",
        () -> {
          cancelFlow();
          home();
        });
    if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED)
      requestPermissions(new String[] {Manifest.permission.CAMERA}, 7);
  }

  @Override
  public void onRequestPermissionsResult(int r, String[] p, int[] g) {
    super.onRequestPermissionsResult(r, p, g);
    if (r == 7) {
      if (g.length > 0 && g[0] == PackageManager.PERMISSION_GRANTED) openCamera();
      else status.setText("Для сканирования разрешите камеру этому приложению");
    }
  }

  private void openCamera() {
    if (!active
        || !scanning
        || camera != null
        || preview == null
        || !preview.getHolder().getSurface().isValid()
        || checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED)
      return;
    try {
      camera = Camera.open();
      Camera.Parameters params = camera.getParameters();
      List<Camera.Size> sizes = params.getSupportedPreviewSizes();
      Camera.Size chosen =
          Collections.min(
              sizes,
              Comparator.comparingLong(s -> Math.abs((long) s.width * s.height - 640L * 480L)));
      params.setPreviewSize(chosen.width, chosen.height);
      if (params.getSupportedFocusModes().contains(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE))
        params.setFocusMode(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE);
      camera.setParameters(params);
      camera.setDisplayOrientation(90);
      camera.setPreviewDisplay(preview.getHolder());
      camera.setPreviewCallback(
          (data, c) -> {
            long now = android.os.SystemClock.elapsedRealtime();
            if (!scanning || now - lastFrame < 250 || !decoding.compareAndSet(false, true)) return;
            lastFrame = now;
            int token = generation;
            byte[] frame = data.clone();
            Camera.Size size = c.getParameters().getPreviewSize();
            worker.execute(
                () -> {
                  String qr = null;
                  try {
                    MultiFormatReader reader = new MultiFormatReader();
                    Map<DecodeHintType, Object> hints = new EnumMap<>(DecodeHintType.class);
                    hints.put(
                        DecodeHintType.POSSIBLE_FORMATS,
                        Collections.singletonList(BarcodeFormat.QR_CODE));
                    hints.put(DecodeHintType.TRY_HARDER, true);
                    qr =
                        reader
                            .decode(
                                new BinaryBitmap(
                                    new HybridBinarizer(
                                        new PlanarYUVLuminanceSource(
                                            frame,
                                            size.width,
                                            size.height,
                                            0,
                                            0,
                                            size.width,
                                            size.height,
                                            false))),
                                hints)
                            .getText();
                  } catch (Exception ignored) {
                  } finally {
                    Arrays.fill(frame, (byte) 0);
                    decoding.set(false);
                  }
                  if (qr != null) {
                    final String value = qr;
                    runOnUiThread(
                        () -> {
                          if (active && token == generation && scanning) connect(value);
                        });
                  }
                });
          });
      camera.startPreview();
    } catch (Exception e) {
      status.setText("Камера недоступна. Закройте другие приложения камеры и повторите.");
    }
  }

  private void closeCamera() {
    if (camera != null) {
      camera.setPreviewCallback(null);
      camera.stopPreview();
      camera.release();
      camera = null;
    }
  }

  public void surfaceCreated(SurfaceHolder h) {
    openCamera();
  }

  public void surfaceChanged(SurfaceHolder h, int f, int w, int v) {}

  public void surfaceDestroyed(SurfaceHolder h) {
    closeCamera();
  }

  private void connect(String qr) {
    scanning = false;
    closeCamera();
    screen("Перенос · проверка приглашения");
    int token = generation;
    worker.execute(
        () -> {
          Flow created = null;
          try {
            created = Mobileapi.newFlow(qr);
            final Flow next = created;
            synchronized (lifecycle) {
              if (!active || token != generation) {
                next.close();
                return;
              }
              flow = next;
            }
            runOnUiThread(
                () -> {
                  if (active && token == generation) {
                    screen("Подтвердите на Windows");
                    text("Отпечаток запроса этого телефона:", 16);
                    text(next.fingerprint(), 18).setTextIsSelectable(true);
                    text("Отправитель Windows:\n" + next.sender(), 14);
                    button(
                        "Отмена",
                        () -> {
                          cancelFlow();
                          home();
                        });
                  }
                });
            transfer(next, token);
          } catch (Exception e) {
            if (created != null) created.close();
            runOnUiThread(
                () -> {
                  if (active && token == generation) {
                    screen("Приглашение отклонено");
                    text(
                        "Проверьте срок, адрес и подлинность QR. Создайте новое приглашение на"
                            + " Windows.",
                        16);
                    button("Сканировать заново", this::scan);
                  }
                });
          }
        });
  }

  private void transfer(Flow current, int token) {
    try {
      if (!active || token != generation) return;
      current.register();
      boolean ready = current.poll();
      if (!ready) {
        runOnUiThread(
            () -> {
              if (active && token == generation)
                status.postDelayed(
                    () -> {
                      if (active && token == generation)
                        worker.execute(() -> transfer(current, token));
                    },
                    1000);
            });
        return;
      }
      runOnUiThread(
          () -> {
            if (active && token == generation) status.setText("Перенос · снимок проверен");
          });
      synchronized (lifecycle) {
        if (!active || token != generation) return;
        copies.save(current);
      }
      runOnUiThread(
          () -> {
            if (active && token == generation) {
              cancelFlow();
              openSaved();
            }
          });
    } catch (Exception e) {
      runOnUiThread(
          () -> {
            if (active && token == generation) {
              screen("Перенос приостановлен");
              text(
                  "Копия ещё не сохранена. Проверьте сеть и срок приглашения. Повтор использует"
                      + " ключи этого же телефона.",
                  16);
              text(current.fingerprint(), 16);
              button(
                  "Повторить получение",
                  () -> {
                    screen("Перенос");
                    worker.execute(() -> transfer(current, token));
                  });
              button(
                  "Отмена",
                  () -> {
                    cancelFlow();
                    home();
                  });
            }
          });
    }
  }

  private void openSaved() {
    screen("Открытие проверенной копии");
    int token = generation;
    worker.execute(
        () -> {
          try {
            String data;
            synchronized (lifecycle) {
              if (!active || token != generation) return;
              data = copies.open();
            }
            JSONArray records = new JSONArray(data);
            runOnUiThread(
                () -> {
                  if (active && token == generation) {
                    screen("Копия открыта");
                    text("Только чтение · записей: " + records.length(), 18);
                    for (int i = 0; i < records.length(); i++) {
                      JSONObject r = records.optJSONObject(i);
                      text(
                          r.optString("title")
                              + "\n"
                              + r.optString("login")
                              + "\nID: "
                              + r.optString("id"),
                          17);
                    }
                    button(
                        "Заблокировать копию",
                        () -> {
                          cancelFlow();
                          home();
                        });
                  }
                });
          } catch (Exception e) {
            runOnUiThread(
                () -> {
                  if (active && token == generation) {
                    screen("Копия не открыта");
                    text("Не удалось проверить сохранённую копию или ключ Android Keystore.", 16);
                    button("Назад", this::home);
                  }
                });
          }
        });
  }

  private void cancelFlow() {
    synchronized (lifecycle) {
      generation++;
      Flow old = flow;
      flow = null;
      if (old != null) new Thread(old::close).start();
    }
  }

  @Override
  protected void onPause() {
    synchronized (lifecycle) {
      active = false;
    }
    cancelFlow();
    scanning = false;
    closeCamera();
    if (layout != null) layout.removeAllViews();
    super.onPause();
  }

  @Override
  protected void onResume() {
    super.onResume();
    synchronized (lifecycle) {
      active = true;
    }
    home();
  }

  @Override
  protected void onDestroy() {
    cancelFlow();
    worker.shutdownNow();
    super.onDestroy();
  }
}

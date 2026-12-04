#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <mutex>
#include <thread>

struct BatterySample {
    double voltage_v = 0.0;
    double current_a = 0.0;
    double temp_c = 25.0;
    bool valid = false;
    uint64_t seq = 0;
};

class BatteryHandoverController {
public:
    void start() {
        running_.store(true);
        reader_thread_ = std::thread(&BatteryHandoverController::acquisitionLoop, this);
        control_thread_ = std::thread(&BatteryHandoverController::controlLoop, this);
    }

    void stop() {
        running_.store(false);
        if (reader_thread_.joinable()) reader_thread_.join();
        if (control_thread_.joinable()) control_thread_.join();
    }

private:
    // Simula lectura de telemetria por cable (sustituir por lectura I2C/UART/ADC real)
    BatterySample readFromCableHardware(uint64_t sequence) {
        BatterySample s;
        s.seq = sequence;
        // Ejemplo de lectura simulada; en produccion lee registros del sensor/BMS
        s.voltage_v = 3.72;
        s.current_a = 0.45;
        s.temp_c = 28.5;
        s.valid = std::isfinite(s.voltage_v) && std::isfinite(s.current_a) && std::isfinite(s.temp_c);
        return s;
    }

    void acquisitionLoop() {
        uint64_t seq = 1;
        while (running_.load()) {
            BatterySample sample = readFromCableHardware(seq++);
            {
                std::lock_guard<std::mutex> lock(mtx_);
                latest_sample_ = sample;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }
    }

    void setCableOutputEnabled(bool enable) {
        if (enable != output_enabled_) {
            output_enabled_ = enable;
            // Aqui escribirias en tu interfaz Linux (p.ej. GPIO/sysfs/libgpiod o comando al BMS)
            std::cout << "[HANDOVER ACTUACION] Salida por cable -> "
                      << (output_enabled_ ? "HABILITADA" : "CORTADA") << "\n";
        }
    }

    void controlLoop() {
        constexpr double kMinSafeV = 3.00;
        constexpr double kMaxSafeV = 4.20;
        constexpr double kMaxSafeTempC = 45.0;

        while (running_.load()) {
            BatterySample current_view;
            {
                std::lock_guard<std::mutex> lock(mtx_);
                current_view = latest_sample_;
            }

            if (!current_view.valid) {
                setCableOutputEnabled(false);
            } else {
                bool safe = (current_view.voltage_v >= kMinSafeV) &&
                            (current_view.voltage_v <= kMaxSafeV) &&
                            (current_view.temp_c <= kMaxSafeTempC);
                setCableOutputEnabled(safe);
            }

            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }

    std::atomic<bool> running_{false};
    std::mutex mtx_;
    BatterySample latest_sample_;
    bool output_enabled_ = false;
    std::thread reader_thread_;
    std::thread control_thread_;
};

int main() {
    BatteryHandoverController ctrl;
    ctrl.start();
    std::this_thread::sleep_for(std::chrono::seconds(2));
    ctrl.stop();
    return 0;
}

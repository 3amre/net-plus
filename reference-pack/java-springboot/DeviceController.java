package com.netpulse.master.controller;

import com.netpulse.master.model.DeviceEntity;
import com.netpulse.master.repository.DeviceRepository;
import jakarta.validation.Valid;
import java.net.URI;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

/**
 * DeviceController.java — Spring Boot 3 REST Controller Reference
 * ============================================================================
 * Study & Interview Notes:
 * - `@RestController` = `@Controller` + `@ResponseBody` (serializes objects to
 *   JSON automatically via Jackson).
 * - Uses Constructor Injection (`private final DeviceRepository repo`) instead
 *   of field `@Autowired`, which enables immutability and easy unit testing.
 * - Returns explicit `ResponseEntity<T>` status codes (`200 OK`, `201 Created`,
 *   `404 Not Found`, `409 Conflict`) following RESTful API best practices.
 */
@RestController
@RequestMapping("/api/devices")
public class DeviceController {

    private final DeviceRepository deviceRepository;

    public DeviceController(DeviceRepository deviceRepository) {
        this.deviceRepository = deviceRepository;
    }

    /**
     * GET /api/devices?q=...
     * Lists all monitored infrastructure nodes or filters via JPQL search.
     */
    @GetMapping
    public ResponseEntity<Map<String, Object>> listDevices(
            @RequestParam(value = "q", required = false) String query) {
        List<DeviceEntity> devices = (query != null && !query.isBlank())
                ? deviceRepository.searchDevices(query.trim())
                : deviceRepository.findAll();

        return ResponseEntity.ok(Map.of(
                "devices", devices,
                "count", devices.size(),
                "timestamp", Instant.now().toString()
        ));
    }

    /**
     * GET /api/devices/{id}
     * Returns a single device or HTTP 404 if not found.
     */
    @GetMapping("/{id}")
    public ResponseEntity<DeviceEntity> getDevice(@PathVariable Long id) {
        return deviceRepository.findById(id)
                .map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.notFound().build());
    }

    /**
     * POST /api/devices
     * Validates payload via Jakarta `@Valid`, prevents duplicate hostnames
     * (409 Conflict), and returns `201 Created` with a `Location` header.
     */
    @PostMapping
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<?> createDevice(@Valid @RequestBody DeviceEntity request) {
        if (deviceRepository.existsByHostnameIgnoreCase(request.getHostname())) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(Map.of("error", "Hostname already exists: " + request.getHostname()));
        }
        DeviceEntity saved = deviceRepository.save(request);
        URI location = URI.create("/api/devices/" + saved.getId());
        return ResponseEntity.created(location).body(Map.of(
                "device", saved,
                "message", "Device created"
        ));
    }

    /**
     * DELETE /api/devices/{id}
     * Idempotency note: deletes resource if present and returns 200/204, or 404.
     */
    @DeleteMapping("/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<?> deleteDevice(@PathVariable Long id) {
        if (!deviceRepository.existsById(id)) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(Map.of("error", "Device not found: " + id));
        }
        deviceRepository.deleteById(id);
        return ResponseEntity.ok(Map.of("deleted_id", id, "message", "Device deleted"));
    }
}

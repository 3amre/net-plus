package com.netpulse.master.repository;

import com.netpulse.master.model.DeviceEntity;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

/**
 * DeviceRepository.java — Spring Data JPA Data Access Interface
 * ============================================================================
 * Study & Interview Notes:
 * - Extending `JpaRepository<DeviceEntity, Long>` gives us CRUD, pagination,
 *   and sorting (`findAll`, `findById`, `save`, `deleteById`) with zero boilerplate.
 * - Spring Data parses method names ("Derived Query Methods") at startup and
 *   generates parameterized SQL queries automatically (preventing SQL injection).
 */
@Repository
public interface DeviceRepository extends JpaRepository<DeviceEntity, Long> {

    // Derived query: SELECT * FROM devices WHERE hostname = ?
    Optional<DeviceEntity> findByHostnameIgnoreCase(String hostname);

    // Check existence efficiently without loading the full entity row.
    boolean existsByHostnameIgnoreCase(String hostname);

    // Derived query: filter by status (online, degraded, offline, unknown).
    List<DeviceEntity> findByStatusOrderByIdAsc(String status);

    // Derived query: filter by environment and device type (uses composite index).
    List<DeviceEntity> findByEnvironmentAndDeviceType(String environment, String deviceType);

    /**
     * Custom JPQL search across hostname, IP address, and DC location.
     * Note: `:term` is bound as a JDBC PreparedStatement parameter (`?`), never
     * concatenated as raw SQL text.
     */
    @Query("""
        SELECT d FROM DeviceEntity d
        WHERE LOWER(d.hostname) LIKE LOWER(CONCAT('%', :term, '%'))
           OR LOWER(d.ipAddress) LIKE LOWER(CONCAT('%', :term, '%'))
           OR LOWER(d.location) LIKE LOWER(CONCAT('%', :term, '%'))
        ORDER BY d.id ASC
        """)
    List<DeviceEntity> searchDevices(@Param("term") String term);
}
